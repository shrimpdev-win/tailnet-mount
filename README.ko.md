<div align="center">
  <img src="src-tauri/icons/app-icon.png" width="88" height="88" alt="">
  <h1>TailnetMount</h1>
  <p>Tailscale 공유 폴더 · 네트워크 드라이브</p>
  <p>
    <a href="https://shrimpdev.win/ko/programs/tailnet-mount/"><img alt="Download — shrimpdev.win" src="https://img.shields.io/badge/Download-shrimpdev.win-0F766E"></a>
    <a href="https://github.com/shrimpdev-win/tailnet-mount/actions/workflows/check.yml"><img alt="Checks" src="https://github.com/shrimpdev-win/tailnet-mount/actions/workflows/check.yml/badge.svg"></a>
    <a href="LICENSE"><img alt="License: GPL-3.0-only" src="https://img.shields.io/badge/License-GPL--3.0--only-475569"></a>
    <a href="https://shrimpdev.win/ko/programs/tailnet-mount/"><img alt="Version: 1.1.0" src="https://img.shields.io/badge/Version-1.1.0-0F766E"></a>
    <img alt="Platform: Windows 10/11" src="https://img.shields.io/badge/Platform-Windows%2010%2F11-475569">
    <img alt="Languages: EN · KO · JA · ZH" src="https://img.shields.io/badge/Languages-EN%20%C2%B7%20KO%20%C2%B7%20JA%20%C2%B7%20ZH-475569">
  </p>
</div>

[English](README.md) | **한국어**

**[shrimpdev.win에서 Windows용 TailnetMount 다운로드](https://shrimpdev.win/ko/programs/tailnet-mount/)**

**두 기기 모두 Tailscale이 필요합니다.** 개인이 비상업적 목적으로 사용할 때는 [Personal 요금제](https://tailscale.com/pricing)가 무료입니다. 각 기기에서 로그인한 뒤 같은 테일넷에서 서로 통신할 수 있는지 확인하세요.

TailnetMount는 Windows 작업 표시줄의 알림 영역에서 실행됩니다. PC나 NAS의 SMB 공유 폴더를 한 번 연결하면 파일 탐색기에서 드라이브 문자로 열 수 있습니다. 상대 기기가 절전 모드로 전환되면 사용하지 않는 드라이브의 연결을 해제하고, 기기가 돌아오면 다시 연결합니다.

*TailnetMount는 독립 오픈소스 프로젝트입니다. Tailscale Inc.와 제휴 관계가 없으며 해당 회사의 공식 인증이나 후원을 받지 않습니다.*

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/hero-dark.png">
  <img src="docs/screenshots/hero-light.png" alt="TailnetMount의 원격 연결 화면과 네트워크 드라이브 상태">
</picture>

## 사용 조건

- Windows 10 또는 11(x64)과 Microsoft Edge WebView2 런타임이 필요합니다.
- 이 PC에서 Tailscale에 연결하고 명령줄 도구를 실행할 수 있어야 합니다.
- 원격 기기에 SMB 공유 폴더와 접근 권한이 있는 계정이 필요합니다. 테일넷 정책에서도 SMB 통신(TCP 445)을 허용해야 합니다. 원격 기기의 SMB 로그인은 Tailscale 로그인과 별개입니다.
- 내 PC의 공유 폴더와 방화벽 규칙을 만들거나 변경하려면 관리자 승인이 필요합니다.

## 다운로드 및 설치

1. **[공식 사이트에서 Windows 설치 파일](https://shrimpdev.win/ko/programs/tailnet-mount/)**을 받으세요. 설치 화면에서 언어와 자동 실행, 바탕 화면 바로 가기 옵션을 선택하고 **설치**를 누르세요. 기본 설치 경로는 `%LOCALAPPDATA%\TailnetMount`입니다.
2. TailnetMount를 실행하고 작업 표시줄 알림 영역에서 앱 아이콘을 클릭하세요. **원격 연결**에서 기기를 선택하고, 로그인 창이 뜨면 해당 기기의 계정으로 로그인하세요.
3. 공유 폴더 행에서 **자동 연결** 스위치를 켜면 빈 드라이브 문자가 자동으로 지정됩니다. 드라이브 문자를 직접 지정하려면 **문자 ▾**를 누르고 빈 문자를 선택한 뒤 **연결**을 누르세요.
4. 연결을 마치면 **원격 연결** 탭 맨 위의 **연결된 드라이브**에서 드라이브를 한 번 클릭해 파일 탐색기로 열 수 있습니다. PC 목록을 다시 펼칠 필요가 없습니다.

저장 목록에 드라이브를 남겨 두고 연결만 해제하려면 **자동 연결**을 끄세요.

이 PC의 폴더를 공유하려면 **내 폴더 공유**에서 로컬 폴더를 선택하세요. 새 공유는 현재 Windows 계정에 읽기 전용 권한과 SMB3 전송 암호화·접근 기반 열거(ABE)를 기본으로 적용합니다. PC 목록에서 우클릭(또는 `⋯` 버튼)으로 별칭 지정, 오프라인 PC 숨기기, PC 차단(접근 제한), 내 공유 폴더 허용을 바로 설정할 수 있으며, **설정 → 보안**에서 호스트 SMB 점검과 **긴급 잠금**을 관리합니다. 관리자 승인 전에 권한을 확인하고, 기존에 근거리 통신망으로 파일을 공유했다면 방화벽 경고도 살펴보세요.

언어별 공식 다운로드 페이지 · [English](https://shrimpdev.win/en/programs/tailnet-mount/) · [한국어](https://shrimpdev.win/ko/programs/tailnet-mount/) · [日本語](https://shrimpdev.win/ja/programs/tailnet-mount/) · [简体中文](https://shrimpdev.win/zh/programs/tailnet-mount/)

## 앱을 제거해도 남는 데이터

제거할 때 정리 옵션을 선택하면 설치 설정이 지워지고 WebView 데이터와 캐시가 들어 있는 두 폴더(`%APPDATA%\app.tailnetmount.tray`, `%LOCALAPPDATA%\app.tailnetmount.tray`)가 삭제됩니다. 이 옵션을 선택해도 다음 항목은 유지됩니다.

- 드라이브와 공유 설정은 `%APPDATA%\TailnetMount\config.json`에, 암호화된 보안 정책은 `%APPDATA%\TailnetMount\security.dat`에 남아 재설치 후 다시 사용할 수 있습니다.
- 저장한 원격 계정 정보는 **Windows 자격 증명 관리자**에 남습니다. 필요 없으면 여기에서 삭제하세요.
- Windows 폴더 공유와 원본 파일은 그대로 유지됩니다. 공유를 중지하려면 앱을 제거하기 전에 **내 폴더 공유**에서 중지하세요.

## TailnetMount, Taildrive, Windows 네트워크 드라이브 비교

| 구분 | TailnetMount | [Taildrive](https://tailscale.com/docs/features/taildrive) | Windows 네트워크 드라이브 |
|---|---|---|---|
| 파일 접근 | Windows 기본 SMB로 기존 공유 폴더에 연결 | Taildrive로 공유한 폴더에 WebDAV로 연결 | SMB 공유 폴더 연결 시 Windows 기본 SMB 사용 |
| 상대 기기가 절전 상태일 때 | 일정 시간 응답이 없으면 유휴 드라이브 해제를 시도해 탐색기 멈춤을 줄임 | 상대 기기가 온라인일 때 폴더에 접근 가능 | 연결을 유지하면 응답을 기다리는 동안 탐색기가 멈출 수 있음 |
| 내 폴더 공유 | Tailscale 인터페이스로 한정한 TCP 445 허용 규칙 추가 | 별도 SMB 서버 없이 Taildrive 권한 사용 | 사용자가 SMB 권한과 방화벽 범위를 직접 설정 |
| 적합한 경우 | 여러 PC와 NAS가 수시로 켜지고 꺼질 때 | SMB 설정 없이 폴더를 공유할 때 | 고정된 공유 폴더를 Windows 기본 기능으로 연결할 때 |

TailnetMount는 수동으로 드라이브를 연결할 때와 같은 Windows SMB 클라이언트를 사용합니다. 전송 속도는 서버, 디스크, 네트워크 경로에 따라 달라집니다. 오프라인 사본은 제공하지 않으며 탐색기의 응답 지연이 완전히 사라지지는 않습니다. 강제로 연결을 해제하면 작업 중인 내용을 잃을 수 있으므로 먼저 파일을 저장하고 닫으세요. 다른 방화벽 규칙이 더 넓은 접근을 허용할 수 있습니다. 자세한 내용은 [보안 안내](SECURITY.md)를 참고하세요.

## 소스에서 빌드하기

Windows x64에서 Rust 안정 버전(MSVC, rustfmt, Clippy 포함), Node.js 22 LTS 이상과 npm을 준비하세요. [Tauri의 Windows 개발 환경 안내](https://v2.tauri.app/start/prerequisites/)에 따라 C++ 빌드 도구, Windows SDK, WebView2도 설치하세요. 브라우저 테스트는 Chrome 또는 Edge에서 가상 기기를 사용합니다. 저장소 루트에서 다음 명령을 실행하세요.

```powershell
npm ci
npm run check
npm run test:ui
cargo fmt --manifest-path src-tauri/Cargo.toml --check
cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path src-tauri/Cargo.toml
cargo fmt --manifest-path installer/Cargo.toml --check
cargo clippy --manifest-path installer/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path installer/Cargo.toml
npm run build:modern
```

`npm run build:modern`은 NSIS 설치 파일을 빌드한 다음 이를 내장한 설치 프로그램을 `src-tauri/target/release/bundle/modern/`에 만듭니다. 기본 NSIS 설치 파일만 필요하면 `npm run build`를 실행하세요. 결과는 `src-tauri/target/release/bundle/nsis/`에 생성됩니다.

개발 중에는 `npm run dev`로 트레이 앱을 실행할 수 있습니다. 테스트 방법은 [기여 안내](CONTRIBUTING.md)를 참고하세요.

## 라이선스

Copyright © 2026 shrimpdev. GPL-3.0-only로 배포합니다. 전문은 [LICENSE](LICENSE)에서 확인하세요.
