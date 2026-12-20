// Node 24 and local Chrome or Edge. All wizard assets are served on loopback.
const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const { setTimeout: sleep } = require("node:timers/promises");
const { readFileSync, mkdtempSync, writeFileSync, existsSync, rmSync } = require("node:fs");
const { createServer } = require("node:http");
const { join } = require("node:path");
const { tmpdir } = require("node:os");
const { once } = require("node:events");
const src = join(__dirname, "../src");
const root = join(__dirname, "../..");
const shots = mkdtempSync(join(tmpdir(), "TailnetMount-QA-"));
const files = new Map([
  ["/wizard.html", ["text/html", join(src,"wizard.html")]],
  ["/wizard.css", ["text/css", join(src,"wizard.css")]],
  ["/wizard.js", ["application/javascript", join(src,"wizard.js")]],
  ["/app-icon.png", ["image/png", join(root,"src-tauri/icons/app-icon.png")]],
]);
const init = { event:"init", version:"1.0.1", path:"D:\\Users\\Demo\\AppData\\Local\\TailnetMount",
  translations:require("../src/translations.json"), license:readFileSync(join(root,"LICENSE"),"utf8") };
const server = createServer((req,res) => {
  const item = files.get(req.url);
  if (!item) return res.writeHead(404).end();
  res.writeHead(200,{"Content-Type":item[0]}).end(readFileSync(item[1]));
});

function browserPath() {
  const dirs = [process.env.ProgramFiles, process.env["ProgramFiles(x86)"], process.env.LOCALAPPDATA];
  for (const base of dirs.filter(Boolean)) {
    for (const name of ["Google/Chrome/Application/chrome.exe", "Microsoft/Edge/Application/msedge.exe"]) {
      const path = join(base, name);
      if (existsSync(path)) return path;
    }
  }
  throw new Error("Local Chrome or Edge required");
}

async function connect(profile, child) {
  const deadline = Date.now() + 15000;
  let last;
  while (Date.now() < deadline && child.exitCode === null) {
    try {
      const port = Number(readFileSync(join(profile, "DevToolsActivePort"), "utf8").split("\n")[0]);
      assert(Number.isInteger(port) && port > 0 && port <= 65535);
      const response = await fetch("http://127.0.0.1:" + port + "/json/list", {signal: AbortSignal.timeout(2000)});
      const target = (await response.json()).find(p => p.type === "page" && p.url === "about:blank");
      if (target) {
        const socket = new WebSocket(target.webSocketDebuggerUrl);
        try {
          await once(socket, "open", {signal: AbortSignal.timeout(2000)});
          return socket;
        } catch (err) {
          socket.close();
          throw err;
        }
      }
    } catch (err) { last = err; }
    await sleep(100);
  }
  throw new Error("CDP startup failed", {cause:last});
}

function protocol(socket, failures) {
  const pending = new Map();
  let serial = 0;
  socket.onmessage = ({data}) => {
    const {id, result, error, method, params} = JSON.parse(data);
    if (id) {
      pending.get(id)?.(error && new Error(error.message), result);
    } else if (method === "Runtime.exceptionThrown" ||
      (method === "Runtime.consoleAPICalled" && ["error","assert"].includes(params.type)) ||
      (method === "Log.entryAdded" && params.entry.level === "error") ||
      (method === "Network.responseReceived" && params.response.status >= 400)) {
      failures.push([method,params]);
    }
  };
  socket.onclose = () => {
    for (const finish of pending.values()) finish(new Error("CDP disconnected"));
  };
  return (method, params = {}) => new Promise((resolve,reject) => {
    assert.equal(socket.readyState, WebSocket.OPEN);
    const id = ++serial;
    const finish = (err, result) => {
      clearTimeout(timer);
      pending.delete(id);
      if (err) reject(err);
      else resolve(result);
    };
    const timer = setTimeout(() => finish(new Error("CDP timeout " + method)), 10000);
    pending.set(id, finish);
    socket.send(JSON.stringify({id,method,params}));
  });
}

async function test(cdp, failures) {
  let minimumContrast = 21;
  for (const domain of ["Page","Runtime","Network","Log"]) await cdp(domain + ".enable");
  await cdp("Emulation.setDeviceMetricsOverride", {width:420,height:452,deviceScaleFactor:1,mobile:false});
  const inject = info => {
    window.calls = [];
    window.ipc = {postMessage(raw) {
      const msg = JSON.parse(raw);
      window.calls.push(msg);
      if (msg.action==="ready") window.setupUpdate(info);
    }};
  };
  await cdp("Page.addScriptToEvaluateOnNewDocument", {source:"(" + inject + ")(" + JSON.stringify(init) + ")"});
  const evaluate = async (fn,arg) => {
    const expression = "(" + fn + ")(" + JSON.stringify(arg) + ")";
    const {result, exceptionDetails} = await cdp("Runtime.evaluate",{expression,returnByValue:true,awaitPromise:true});
    assert(!exceptionDetails, exceptionDetails?.exception?.description || expression);
    return result.value;
  };
  const open = async () => {
    const {loaderId, errorText} = await cdp("Page.navigate", {
      url:"http://127.0.0.1:" + server.address().port + "/wizard.html"
    });
    assert(!errorText, errorText);
    for (let i=0; i<100; i++) {
      const {frameTree} = await cdp("Page.getFrameTree");
      if (frameTree.frame.loaderId === loaderId &&
          await evaluate(() => document.readyState === "complete" && window.calls?.[0]?.action === "ready")) return;
      await sleep(40);
    }
    throw new Error("Wizard did not become ready");
  };
  const click = async selector => {
    const point = await evaluate(s => {
      const el = document.querySelector(s);
      if (!el?.getClientRects().length || el.disabled) throw new Error("Not clickable " + s);
      const {x,y,width,height} = el.getBoundingClientRect();
      return {x:x+width/2,y:y+height/2};
    },selector);
    for (const type of ["mousePressed","mouseReleased"]) {
      await cdp("Input.dispatchMouseEvent",{type,...point,button:"left",clickCount:1});
    }
  };
  let count = 0;
  const update = msg=>evaluate(value=>window.setupUpdate(value),msg);
  for (const colorScheme of ["light","dark"]) for(const lang of ["en","ko","ja","zh"]) {
    const capture = async name=>{
      const id = [colorScheme,lang,name].join("-");
      const {errors, contrast} = await evaluate(()=>{
        const bad = [];
        let min = 21;
        const rgb = s => s.match(/[\d.]+/g).map(Number);
        const luminance = c => c.slice(0,3).reduce((y,x,i)=>{
          const v=x/255;
          return y+[.2126,.7152,.0722][i]*(v<=.04045?v/12.92:((v+.055)/1.055)**2.4);
        },0);
        const background = el => {
          const style=getComputedStyle(el);
          const color=rgb(style.backgroundColor);
          if(color.length===3) return color;
          if(!el.parentElement) return [255,255,255];
          const base=background(el.parentElement);
          return base.map((v,i)=>v+(color[i]-v)*color[3]);
        };
        for(const el of document.querySelectorAll("body *")) {
          if(!el.getClientRects().length || !Array.from(el.childNodes).some(n=>n.nodeType===3 && n.textContent.trim())) continue;
          const fg=luminance(rgb(getComputedStyle(el).color)), bg=luminance(background(el));
          const ratio=(Math.max(fg,bg)+.05)/(Math.min(fg,bg)+.05);
          if(ratio<4.5) bad.push("contrast "+el.tagName+"#"+el.id+" "+ratio);
          min=Math.min(min,ratio);
        }
        const root=document.documentElement;
        if(root.scrollWidth>420 || root.scrollHeight>452 || innerWidth!==420 || innerHeight!==452)
          bad.push("overflow "+root.scrollWidth+"x"+root.scrollHeight);
        const controls = [];
        for(const el of document.querySelectorAll("button,main,section,h1,p,img,progress,footer,header,#location,pre")) {
          if(!el.getClientRects().length) continue;
          const r=el.getBoundingClientRect();
          if(!r.width || !r.height || r.top<0 || r.left<0 || r.bottom>452 || r.right>420)
            bad.push("bounds "+el.tagName+"#"+el.id);
          if(el.tagName==="IMG" && !el.naturalWidth) bad.push("icon");
          if(el.tagName!=="PRE" && (el.scrollWidth>el.clientWidth || el.scrollHeight>el.clientHeight))
            bad.push("clipping "+el.tagName+"#"+el.id);
          if(el.tagName==="BUTTON"){
            for(const prev of controls) {
              if(r.left<prev.right && prev.left<r.right && r.top<prev.bottom && prev.top<r.bottom)
                bad.push("overlap "+el.id);
            }
            controls.push(r);
          }
        }
        return {errors:bad,contrast:min};
      });
      minimumContrast=Math.min(minimumContrast,contrast);
      failures.push(...errors.map(e=>id+" "+e));
      const {data} = await cdp("Page.captureScreenshot",{format:"png"});
      writeFileSync(join(shots,id+".png"),Buffer.from(data,"base64"));
      count++;
    };
    await cdp("Emulation.setEmulatedMedia",{features:[
      {name:"prefers-color-scheme",value:colorScheme},
      {name:"prefers-reduced-motion",value:"reduce"}
    ]});
    await open();
    assert.equal(await evaluate(()=>matchMedia("(prefers-color-scheme: dark)").matches),colorScheme==="dark");
    await click("button[lang="+lang+"]");
    await evaluate(()=>document.fonts.ready.then(()=>true));
    assert.equal(await evaluate(()=>document.documentElement.lang),lang);
    await capture("start");
    await click("#licenseButton");
    await capture("license");
    await click("#gnu");
    assert.equal(await evaluate(()=>calls.at(-1).target),"license");
    for(const type of ["keyDown","keyUp"]) await cdp("Input.dispatchKeyEvent",{type,key:"Escape",code:"Escape",windowsVirtualKeyCode:27});
    await click("#install");
    assert.deepEqual(await evaluate(()=>calls.at(-1)),{action:"install",autostart:true,desktop_shortcut:false});
    for(const stage of ["verify","install","options"]){
      await update({event:"progress",stage});
      await capture(stage==="install"?"progress":stage);
    }
    await update({event:"error",code:"options"});
    await capture("error");
    for(let attempt=1; attempt<=2; attempt++){
      if(attempt===2) await update({event:"error",code:"options"});
      await click("#retry");
      assert.deepEqual(await evaluate(()=>calls.filter(c=>["install","retry_options"].includes(c.action)).map(c=>c.action)),
        ["install",...Array(attempt).fill("retry_options")]);
      assert.equal(await evaluate(()=>!document.getElementById("progress").hidden && document.getElementById("bar").value===91),true);
    }
    await update({event:"done",tailscaleInstalled:false});
    await capture("done");
    await click("#download");
    assert.equal(await evaluate(()=>calls.at(-1).target),"tailscale_download");
    await update({event:"done",tailscaleInstalled:true});
    assert.equal(await evaluate(()=>!!document.getElementById("download").getClientRects().length),false);
    await capture("installed");
    await click("#launch");
    assert.equal(await evaluate(()=>calls.at(-1).action),"launch");
    await open();
    await click("#startup");
    await click("#desktop");
    await click("#install");
    assert.deepEqual(await evaluate(()=>calls.at(-1)),{action:"install",autostart:false,desktop_shortcut:true});
  }
  assert.equal(count,64);
  assert.deepEqual(failures,[]);
  console.log({count,minimumContrast,failures,installRequestsPerOptionsRetryScenario:1});
}

(async()=>{
  let child, exited, socket, cdp, profile;
  let passed = false;
  const failures = [];
  try {
    server.listen(0,"127.0.0.1");
    await once(server,"listening");
    profile = mkdtempSync(join(tmpdir(),"TailnetMount-Browser-"));
    child = spawn(browserPath(), [
      "--headless=new","--no-first-run","--no-default-browser-check","--disable-background-networking",
      "--disable-extensions","--remote-debugging-port=0","--user-data-dir="+profile,"about:blank"
    ],{stdio:"ignore",windowsHide:true});
    exited = once(child,"exit").catch(()=>{});
    await once(child,"spawn");
    socket = await connect(profile,child);
    cdp = protocol(socket,failures);
    await test(cdp, failures);
    passed = true;
  } finally {
    server.close();
    server.closeAllConnections();
    if (cdp) await cdp("Browser.close").catch(()=>{});
    socket?.close();
    if (child?.pid && child.exitCode === null) {
      const timer = setTimeout(()=>child.kill(),3000);
      await exited;
      clearTimeout(timer);
    }
    const cleanup = path => rmSync(path,{recursive:true,force:true,maxRetries:8,retryDelay:150});
    if (profile) cleanup(profile);
    if (!passed || process.env.KEEP_INSTALLER_SHOTS==="1") console.log("Screenshots",shots);
    else cleanup(shots);
  }
})().catch(e=>{ console.error(e); process.exitCode=1; });
