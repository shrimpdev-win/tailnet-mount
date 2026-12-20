"""Check browser assets, secrets in Rust logging, and npm lockfile integrity."""
import json
import re
import sys
from pathlib import Path

SHA512_RE = re.compile(r"^sha512-[A-Za-z0-9+/]{86}==$")


def violations(path, text, checks):
    for name, regex in checks.items():
        for match in re.finditer(regex, text, re.I | re.S):
            yield f"{path}:{text.count(chr(10), 0, match.start()) + 1} {name}"


HTML = {
    "inline style": r"<style\b|[\s/]style\s*=",
    "inline handler": r"[\s/]on[a-z]+\s*=|javascript\s*:",
    "inline script": r"<script\b(?![^>]*\ssrc\s*=)|<script\b[^>]*>\s*(?!\s|</script\s*>)",
}
BROWSER = {
    "HTML mutation": (
        r"\b(?:innerHTML|outerHTML|insertAdjacentHTML|setHTMLUnsafe|parseHTMLUnsafe|"
        r"createContextualFragment)\b|document\.write(?:ln)?\s*\("
    ),
    "dynamic code": r"\beval\s*\(|(?:\bnew\s+)?\bFunction\s*\(",
    "style injection": r"""setAttribute\s*\(\s*['"`]style['"`]|\.cssText\s*=""",
}
RUST = {
    "potential secret in log": (
        r"\b(?:trace|debug|info|warn|error|dbg|e?print(?:ln)?|write(?:ln)?)!\s*[(\[{]"
        r"(?:(?!\)\s*;|\]\s*;|\}\s*;).)*?"
        r"(?<![a-z0-9])(?:pass(?:word)?|secret|cred(?:ential)?|blob|token|pin|"
        r"key_der|session_id|account_sid|caller_sid|payload|encoded|unc)(?![a-z0-9])"
    )
}


def browser_fixtures():
    tests = [
        "<style>p{}</style>",
        '<div style="display:none">',
        "<img/onerror=alert(1)>",
        "<script>run()</script>",
        "a.innerHTML",
        "a.outerHTML",
        "a.insertAdjacentHTML(",
        "document.writeln(x)",
        "el.setHTMLUnsafe(x)",
        "range.createContextualFragment(x)",
        "eval(x)",
        "new Function(x)",
        "Function('return 1')",
        "el.setAttribute(`style`, 'color:red')",
    ]
    for i, text in enumerate(tests):
        if not list(violations("fixture", text, BROWSER | HTML)):
            yield f"Browser rule missed fixture {i}"
    yield from violations(
        "external script", '<script src="app.js" defer></script>', BROWSER | HTML
    )
    rust_samples = [
        'eprintln!("leak {}", pass);',
        'eprintln!("leak {}", user_password);',
        'println!["leak {}", saved_cred];',
        'dbg!{secret_bytes};',
        'writeln!(buf, "{}", cred_blob);',
        'eprintln!("leak {}", token);',
    ]
    for sample in rust_samples:
        if not list(violations("fixture", sample, RUST)):
            yield f"Rust logging rule missed: {sample}"


def check(fixtures_only=False):
    root = Path(__file__).resolve().parents[1]
    yield from browser_fixtures()
    if fixtures_only:
        return
    for ui_dir in (root / "ui", root / "installer" / "src"):
        for path in sorted(ui_dir.rglob("*")):
            if path.suffix.lower() in {".html", ".js", ".mjs"}:
                rules = BROWSER | HTML if path.suffix.lower() == ".html" else BROWSER
                yield from violations(path, path.read_text(encoding="utf-8"), rules)
    for src_dir in (root / "src-tauri" / "src", root / "installer" / "src"):
        for path in sorted(src_dir.rglob("*.rs")):
            yield from violations(path, path.read_text(encoding="utf-8"), RUST)
    lock_path = root / "package-lock.json"
    if not lock_path.is_file():
        yield "Missing package-lock.json"
        return
    lock = json.loads(lock_path.read_text(encoding="utf-8"))
    packages = lock.get("packages")
    if not isinstance(packages, dict) or len(packages) < 2:
        yield "package-lock.json has missing or empty packages map"
        return
    for name, pkg in packages.items():
        if not name:
            continue
        integrity = pkg.get("integrity", "")
        if not isinstance(integrity, str) or not SHA512_RE.match(integrity):
            yield f"Invalid or missing sha512 integrity in package-lock.json for {name}"
        if not pkg.get("link"):
            resolved = pkg.get("resolved", "")
            if not (
                isinstance(resolved, str)
                and resolved.startswith("https://registry.npmjs.org/")
            ):
                yield f"Unexpected or missing package registry URL in package-lock.json for {name}: {resolved}"


if __name__ == "__main__":
    errors = list(check(fixtures_only=sys.argv[1:] == ["--fixtures-only"]))
    if errors:
        sys.exit("\n".join(errors))
