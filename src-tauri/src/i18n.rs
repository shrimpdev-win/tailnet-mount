//! Fixed user-facing messages. Never substitute operating system error text.
use std::sync::atomic::{AtomicU8, Ordering};
use winreg::{enums::HKEY_CURRENT_USER, RegKey};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Locale {
    En,
    Ko,
    Ja,
    Zh,
}

static ACTIVE_LOCALE: AtomicU8 = AtomicU8::new(Locale::En as u8);

pub(crate) fn parse(code: &str) -> Locale {
    match code {
        "ko" => Locale::Ko,
        "ja" => Locale::Ja,
        "zh" => Locale::Zh,
        _ => Locale::En,
    }
}

fn windows_locale(name: &str) -> Locale {
    parse(&name.get(..2).unwrap_or_default().to_ascii_lowercase())
}

pub fn init() {
    let name: String = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey(r"Control Panel\International")
        .and_then(|key| key.get_value("LocaleName"))
        .unwrap_or_default();
    ACTIVE_LOCALE.store(windows_locale(&name) as u8, Ordering::Relaxed);
}

pub fn set_locale(code: &str) -> Locale {
    let locale = parse(code);
    ACTIVE_LOCALE.store(locale as u8, Ordering::Relaxed);
    locale
}

pub fn current() -> Locale {
    match ACTIVE_LOCALE.load(Ordering::Relaxed) {
        1 => Locale::Ko,
        2 => Locale::Ja,
        3 => Locale::Zh,
        _ => Locale::En,
    }
}

macro_rules! messages {
    ($($key:ident => [$en:literal, $ko:literal, $ja:literal, $zh:literal,]),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub enum Msg { $($key),+ }

        impl Msg {
            #[cfg(test)]
            const ALL: &'static [Self] = &[$(Self::$key),+];

            pub fn text(self, locale: Locale) -> &'static str {
                match self {
                    $(Self::$key => [$en, $ko, $ja, $zh][locale as usize]),+
                }
            }
        }
    };
}

pub fn tr(key: Msg) -> &'static str {
    key.text(current())
}

pub fn windows_error(key: Msg, code: u32) -> String {
    let locale = current();
    format!(
        "{} ({} {code})",
        key.text(locale),
        Msg::WindowsError.text(locale)
    )
}

// Column order follows Locale: English, Korean, Japanese, Simplified Chinese.
messages! {
    ConfigTooLarge => [
        "The settings file exceeds 1 MB. Saving is paused to protect the file.",
        "설정 파일이 1MB를 초과해 원본 보호를 위해 저장을 중단했습니다.",
        "設定ファイルが 1 MB を超えたため、元のファイルを保護するために保存を停止しました。",
        "设置文件超过 1 MB，已暂停保存以保护原文件。",
    ],
    ExposureBroaderConfirm => [
        "Other firewall rules may allow access outside Tailscale. Continue?",
        "다른 방화벽 규칙으로 Tailscale 외부에서도 접근할 수 있습니다. 계속하시겠습니까?",
        "他のファイアウォール規則により Tailscale の外部からもアクセスできる可能性があります。続行しますか？",
        "其他防火墙规则可能允许从 Tailscale 外部访问。是否继续？",
    ],
    ExposureUnknownConfirm => [
        "Could not verify whether access is limited to Tailscale. Continue?",
        "접근 범위가 Tailscale로 제한되는지 확인하지 못했습니다. 계속하시겠습니까?",
        "アクセスが Tailscale 内に限定されているか確認できません。続行しますか？",
        "无法确认访问是否仅限于 Tailscale。是否继续？",
    ],
    ShareOpenFilesConfirm => [
        "Stopping sharing may discard unsaved changes on other devices. Continue?",
        "공유를 중지하면 다른 기기에서 저장하지 않은 변경 내용이 사라질 수 있습니다. 계속하시겠습니까?",
        "共有を停止すると、他のデバイスで未保存の変更が失われる可能性があります。続行しますか？",
        "停止共享可能导致其他设备上未保存的更改丢失。是否继续？",
    ],
    FirewallCleanupPending => [
        "The SMB firewall rule may still be active. Retry cleanup after stopping all managed shares.",
        "SMB 방화벽 규칙이 남아 있을 수 있습니다. 관리 중인 공유를 모두 중지한 후 다시 정리하세요.",
        "SMB ファイアウォール規則が残っている可能性があります。管理中の共有をすべて停止してから再試行してください。",
        "SMB 防火墙规则可能仍然有效。请停止所有受管理的共享后重试清理。",
    ],
    FirewallCleaned => [
        "The SMB firewall rule has been removed.",
        "SMB 방화벽 규칙을 정리했습니다.",
        "SMB ファイアウォール規則を削除しました。",
        "已清理 SMB 防火墙规则。",
    ],
    ForeignCredentialWarn => [
        "Could not confirm which device the saved account belongs to. Verify it before replacing or removing it.",
        "저장된 계정이 어느 기기의 것인지 확인하지 못했습니다. 교체하거나 삭제하기 전에 확인하세요.",
        "保存済みのアカウントの対象デバイスを確認できません。上書きや削除の前にご確認ください。",
        "无法确认已保存的账户属于哪台设备。请在替换或删除前核对。",
    ],
    DataFolder => [
        "Could not find the user data folder.",
        "사용자 데이터 폴더를 찾을 수 없습니다.",
        "ユーザーデータフォルダーが見つかりません。",
        "找不到用户数据文件夹。",
    ],
    TempName => [
        "Could not generate a secure temporary file name.",
        "안전한 임시 파일 이름을 생성하지 못했습니다.",
        "安全な一時ファイル名を生成できませんでした。",
        "无法生成安全的临时文件名。",
    ],
    DataPath => [
        "Could not verify the user data path safely.",
        "사용자 데이터 경로를 안전하게 확인할 수 없습니다.",
        "ユーザーデータのパスを安全に確認できませんでした。",
        "无法安全验证用户数据路径。",
    ],
    BackupMismatch => [
        "The settings backup does not match the original.",
        "설정 원본과 백업이 일치하지 않습니다.",
        "設定のバックアップが元のファイルと一致しません。",
        "设置备份与原文件不一致。",
    ],
    ReadSettings => [
        "Could not read settings. Saving is paused. Check file permissions and restart the app.",
        "설정을 읽지 못해 저장을 중단했습니다. 파일 권한을 확인하고 다시 실행하세요.",
        "設定を読み込めないため保存を停止しました。ファイルの権限を確認し、アプリを再起動してください。",
        "无法读取设置，已暂停保存。请检查文件权限并重启应用。",
    ],
    UnsupportedSettings => [
        "Unsupported settings version. Saving is paused to protect the original.",
        "지원하지 않는 설정 버전입니다. 원본을 보존하기 위해 저장을 중단했습니다.",
        "未対応の設定バージョンです。元のファイルを保護するため保存を停止しました。",
        "不支持此设置版本。为保护原文件，已暂停保存。",
    ],
    DiagnoseSettings => [
        "Unknown settings format. Diagnostics will leave the original unchanged.",
        "설정 형식을 확인할 수 없습니다. 진단 중 원본은 변경하지 않습니다.",
        "設定形式を確認できません。診断中は元のファイルを変更しません。",
        "无法识别设置格式。诊断期间不会更改原文件。",
    ],
    RecoveredSettings => [
        "Damaged settings were backed up. Starting with empty settings.",
        "손상된 설정을 백업하고 빈 설정으로 시작합니다.",
        "破損した設定をバックアップしました。空の設定で起動します。",
        "已备份损坏的设置。将以空设置启动。",
    ],
    BackupFailed => [
        "Could not verify the backup of damaged settings. Saving is paused. Check the original file.",
        "손상된 설정의 백업을 확인하지 못해 저장을 중단했습니다. 원본 파일을 확인하세요.",
        "破損した設定のバックアップを確認できないため保存を停止しました。元のファイルを確認してください。",
        "无法验证损坏设置的备份，已暂停保存。请检查原文件。",
    ],
    UnsupportedSave => [
        "Cannot save an unsupported settings version.",
        "지원하지 않는 설정 버전은 저장할 수 없습니다.",
        "未対応のバージョンの設定は保存できません。",
        "无法保存不支持的设置版本。",
    ],
    SettingsFolder => [
        "Could not create the settings folder.",
        "설정 폴더를 만들 수 없습니다.",
        "設定フォルダーを作成できませんでした。",
        "无法创建设置文件夹。",
    ],
    EncodeSettings => [
        "Could not convert the settings.",
        "설정을 변환하지 못했습니다.",
        "設定を変換できませんでした。",
        "无法转换设置。",
    ],
    TempSettings => [
        "Could not create a temporary settings file.",
        "설정 임시 파일을 만들 수 없습니다.",
        "設定の一時ファイルを作成できませんでした。",
        "无法创建临时设置文件。",
    ],
    SaveSettings => [
        "Could not save changes. Previous settings were kept.",
        "설정을 저장하지 못했습니다. 이전 설정을 유지합니다.",
        "変更を保存できませんでした。以前の設定を保持しています。",
        "无法保存更改。已保留之前的设置。",
    ],
    NullPassword => [
        "Passwords cannot contain a null character.",
        "암호에 널 문자를 사용할 수 없습니다.",
        "パスワードにヌル文字は使用できません。",
        "密码不能包含空字符。",
    ],
    LongPassword => [
        "This password exceeds the Windows credential storage limit.",
        "암호가 Windows 자격 증명 저장 한도를 초과합니다.",
        "パスワードが Windows の資格情報の保存上限を超えています。",
        "密码超出 Windows 凭据存储限制。",
    ],
    AbsolutePath => [
        "Choose an absolute path on a local drive.",
        "로컬 드라이브의 절대 경로를 선택하세요.",
        "ローカルドライブの絶対パスを選択してください。",
        "请选择本地驱动器上的绝对路径。",
    ],
    RelativePath => [
        "Paths with relative components cannot be shared.",
        "상대 경로가 포함된 폴더는 공유할 수 없습니다.",
        "相対パスを含むフォルダーは共有できません。",
        "无法共享路径中包含相对路径的文件夹。",
    ],
    DriveRoot => [
        "Sharing a drive root would expose the entire drive. Choose a subfolder.",
        "드라이브 전체가 노출되므로 최상위 폴더는 공유할 수 없습니다. 하위 폴더를 선택하세요.",
        "ドライブ全体が公開されるため、ルートは共有できません。サブフォルダーを選択してください。",
        "共享根目录会暴露整个驱动器。请选择子文件夹。",
    ],
    SystemFolder => [
        "Windows system and program folders cannot be shared for security reasons.",
        "Windows 시스템 및 프로그램 폴더는 보안상 공유할 수 없습니다.",
        "安全のため、Windows のシステムフォルダーやプログラムフォルダーは共有できません。",
        "出于安全考虑，不能共享 Windows 系统或程序文件夹。",
    ],
    ProfileRoot => [
        "Sharing an entire user profile could expose keys and startup items. Choose a subfolder.",
        "사용자 계정 최상위 폴더 전체는 인증키·시작프로그램 노출 위험이 있어 공유할 수 없습니다. 문서·바탕화면 등 하위 폴더를 선택하세요.",
        "認証鍵やスタートアップ項目が公開されるため、ユーザープロファイル全体は共有できません。サブフォルダーを選択してください。",
        "共享整个用户配置文件夹可能会暴露密钥和启动项。请选择子文件夹。",
    ],
    SensitiveFolder => [
        "Folders containing app data or authentication keys cannot be shared.",
        "앱 데이터 또는 인증키가 있는 폴더는 공유할 수 없습니다.",
        "アプリのデータや認証鍵を含むフォルダーは共有できません。",
        "不能共享包含应用数据或认证密钥的文件夹。",
    ],
    ProtectedFolder => [
        "System and application data folders cannot be shared.",
        "시스템 또는 앱 데이터 폴더는 보안상 공유할 수 없습니다.",
        "システムやアプリのデータフォルダーは共有できません。",
        "不能共享系统或应用数据文件夹。",
    ],
    BadDir => [
        "Could not verify the folder. Select a local folder again.",
        "폴더를 확인하지 못했습니다. 로컬 폴더를 다시 선택하세요.",
        "フォルダーを確認できませんでした。ローカルフォルダーを選び直してください。",
        "无法验证文件夹。请重新选择本地文件夹。",
    ],
    LinkedFolder => [
        "Choose a local folder without shortcuts or junctions.",
        "바로 가기나 연결 지점이 없는 로컬 폴더를 선택하세요.",
        "ショートカットやジャンクションを含まないローカルフォルダーを選択してください。",
        "请选择不含快捷方式或目录联接的本地文件夹。",
    ],
    LocalOnly => [
        "Only folders on local fixed or removable drives can be shared.",
        "고정식 또는 이동식 로컬 드라이브의 폴더만 공유할 수 있습니다.",
        "共有できるのはローカルの固定ドライブまたはリムーバブルドライブ上のフォルダーのみです。",
        "只能共享本地固定或可移动驱动器上的文件夹。",
    ],
    Starting => [
        "Tailscale is starting.",
        "테일스케일을 시작하고 있습니다.",
        "Tailscale を起動しています。",
        "Tailscale 正在启动。",
    ],
    Stopped => [
        "Tailscale is stopped.",
        "테일스케일이 중지되었습니다.",
        "Tailscale は停止しています。",
        "Tailscale 已停止。",
    ],
    StartFailed => [
        "Could not run Tailscale.",
        "테일스케일을 실행할 수 없습니다.",
        "Tailscale を実行できませんでした。",
        "无法运行 Tailscale。",
    ],
    ServiceResponse => [
        "Could not verify the response from the Tailscale service.",
        "테일스케일 서비스 응답을 확인할 수 없습니다.",
        "Tailscale サービスの応答を確認できませんでした。",
        "无法验证 Tailscale 服务的响应。",
    ],
    DriveUsage => [
        "Could not check drive usage.",
        "드라이브 사용 상태를 확인하지 못했습니다.",
        "ドライブの使用状況を確認できませんでした。",
        "无法检查驱动器使用情况。",
    ],
    AccessDenied => [
        "Access denied. Check your account.",
        "접근 권한이 없습니다. 계정을 확인하세요.",
        "アクセスが拒否されました。アカウントを確認してください。",
        "访问被拒绝。请检查账号。",
    ],
    PeerMissing => [
        "Cannot reach the PC. Check that it is on and allows file sharing.",
        "상대 PC를 찾을 수 없습니다. 켜져 있고 파일 공유가 허용돼 있는지 확인하세요.",
        "相手の PC に接続できません。電源が入っていて、ファイル共有が許可されているか確認してください。",
        "无法连接到对方电脑。请确认其已开机并允许文件共享。",
    ],
    SmbResponse => [
        "The server sent an unsupported SMB response.",
        "상대 서버가 지원하지 않는 SMB 응답을 보냈습니다.",
        "サーバーから未対応の SMB 応答が返されました。",
        "服务器返回了不支持的 SMB 响应。",
    ],
    MissingShare => [
        "No shared folder has that name.",
        "그 이름의 공유 폴더가 없습니다.",
        "その名前の共有フォルダーはありません。",
        "没有此名称的共享文件夹。",
    ],
    LetterInUse => [
        "That drive letter is already in use.",
        "드라이브 문자가 이미 사용 중입니다.",
        "このドライブ文字は使用中です。",
        "该驱动器号已被使用。",
    ],
    BadCredentials => [
        "Incorrect username or password.",
        "사용자 이름 또는 암호가 틀렸습니다.",
        "ユーザー名またはパスワードが正しくありません。",
        "用户名或密码错误。",
    ],
    InvalidRequest => [
        "Invalid request. Check the Tailscale address and share name.",
        "잘못된 요청 형식입니다 (테일스케일 주소 및 공유 이름을 확인하세요).",
        "要求が無効です。Tailscale アドレスと共有名を確認してください。",
        "请求无效。请检查 Tailscale 地址和共享名称。",
    ],
    Conflict => [
        "Already connected to this PC with another account. Disconnect first, then try again.",
        "같은 PC에 다른 계정으로 이미 연결돼 있습니다. 기존 연결을 끊은 뒤 다시 시도하세요.",
        "別のアカウントでこの PC に接続中です。接続を切ってから再試行してください。",
        "已使用其他账号连接到此电脑。请先断开连接再重试。",
    ],
    GuestBlocked => [
        "This PC only allows guest access, which Windows blocks. Sign in with an account.",
        "상대 PC가 게스트 접속만 허용하는데 Windows가 이를 막고 있습니다. 계정으로 로그인하세요.",
        "相手の PC はゲスト接続のみを許可していますが、Windows がブロックしています。アカウントでサインインしてください。",
        "对方电脑仅允许来宾访问，Windows 已阻止该方式。请使用账号登录。",
    ],
    AccountRestricted => [
        "Check for account restrictions or an expired password.",
        "계정 사용 제한 또는 암호 만료 상태를 확인하세요.",
        "アカウントの制限やパスワードの有効期限を確認してください。",
        "请检查账号是否受限或密码是否已过期。",
    ],
    NetworkLogin => [
        "This account cannot sign in over the network.",
        "이 계정은 네트워크 로그인이 허용되지 않습니다.",
        "このアカウントはネットワーク経由のサインインを許可されていません。",
        "此账号不允许通过网络登录。",
    ],
    BadUsername => [
        "Invalid username format.",
        "사용자 이름 형식이 올바르지 않습니다.",
        "ユーザー名の形式が正しくありません。",
        "用户名格式无效。",
    ],
    ConnectFailed => [
        "Could not connect.",
        "연결하지 못했습니다.",
        "接続できませんでした。",
        "连接失败。",
    ],
    AccountError => [
        "Could not identify the current Windows account.",
        "현재 Windows 계정을 확인하지 못했습니다.",
        "現在の Windows アカウントを確認できませんでした。",
        "无法确认当前 Windows 账号。",
    ],
    ResultError => [
        "Could not verify the result. Refresh Windows shares.",
        "공유 작업 결과를 확인하지 못했습니다. Windows 공유 상태를 새로 고침하세요.",
        "操作結果を確認できませんでした。Windows の共有一覧を更新してください。",
        "无法确认操作结果。请刷新 Windows 共享列表。",
    ],
    PathMismatch => [
        "The selected folder and shared path differ or have changed. Select the folder again.",
        "선택한 폴더와 실제 공유 경로가 다르거나 변경됐습니다. 다시 선택하세요.",
        "選択したフォルダーと共有パスが異なるか、変更されています。選び直してください。",
        "所选文件夹与共享路径不符或已更改。请重新选择。",
    ],
    ShareLookup => [
        "Could not retrieve Windows shares.",
        "Windows 공유 목록을 확인하지 못했습니다.",
        "Windows の共有一覧を取得できませんでした。",
        "无法获取 Windows 共享列表。",
    ],
    Tunnel => [
        "Check the active Tailscale adapter and current address, then try again.",
        "활성 Tailscale 어댑터와 현재 주소를 확인한 뒤 다시 시도하세요.",
        "使用中の Tailscale アダプターと現在のアドレスを確認して再試行してください。",
        "请检查活动的 Tailscale 适配器和当前地址后重试。",
    ],
    Firewall => [
        "Could not apply or verify the tunnel-only firewall rule.",
        "터널 전용 방화벽 규칙을 적용하거나 확인하지 못했습니다.",
        "トンネル専用のファイアウォール規則を適用または確認できませんでした。",
        "无法应用或验证仅限隧道的防火墙规则。",
    ],
    DuplicateShare => [
        "A share with this name already exists.",
        "같은 이름의 공유가 이미 있습니다.",
        "同じ名前の共有が既にあります。",
        "已存在同名共享。",
    ],
    RegisterShare => [
        "Could not create the Windows share.",
        "Windows에 공유 폴더를 등록하지 못했습니다.",
        "Windows で共有を作成できませんでした。",
        "无法创建 Windows 共享。",
    ],
    ShareAcl => [
        "Cannot change this account’s share permissions while preserving existing permissions.",
        "기존 권한을 보존하면서 이 계정의 공유 권한을 변경할 수 없습니다.",
        "既存の権限を維持したまま、このアカウントの共有権限を変更できません。",
        "无法在保留现有权限的同时更改此账号的共享权限。",
    ],
    VerifyAcl => [
        "Could not verify the new permissions. Check the share again.",
        "변경한 공유 권한을 확인하지 못했습니다. 공유 상태를 다시 확인하세요.",
        "変更後の権限を確認できませんでした。共有状態を再確認してください。",
        "无法验证更改后的权限。请重新检查共享状态。",
    ],
    RemoveShare => [
        "Could not stop sharing. Check the target and permissions.",
        "공유를 중지하지 못했습니다. 대상과 권한을 확인하세요.",
        "共有を停止できませんでした。対象と権限を確認してください。",
        "无法停止共享。请检查共享目标和权限。",
    ],
    Cleanup => [
        "Sharing stopped, but firewall rule removal could not be verified. Try again.",
        "공유는 중지됐지만 방화벽 규칙 정리를 확인하지 못했습니다. 다시 시도하세요.",
        "共有は停止しましたが、ファイアウォール規則の削除を確認できませんでした。再試行してください。",
        "已停止共享，但无法确认防火墙规则是否已删除。请重试。",
    ],
    Rollback => [
        "Some changes could not be undone. Check Windows sharing and firewall settings.",
        "변경을 완전히 되돌리지 못했습니다. Windows 공유 및 방화벽 설정을 확인하세요.",
        "変更を完全に元に戻せませんでした。Windows の共有とファイアウォールの設定を確認してください。",
        "未能撤销所有更改。请检查 Windows 共享和防火墙设置。",
    ],
    SharePathLength => [
        "The share path is too long. Choose a shorter path.",
        "공유 경로가 너무 깁니다. 더 짧은 경로를 선택하세요.",
        "共有パスが長すぎます。短いパスを選択してください。",
        "共享路径过长。请选择较短的路径。",
    ],
    ShareTemp => [
        "Could not securely create a temporary file for sharing.",
        "공유 작업용 임시 파일을 안전하게 만들지 못했습니다.",
        "共有用の一時ファイルを安全に作成できませんでした。",
        "无法安全创建共享所需的临时文件。",
    ],
    Elevation => [
        "Could not request administrator privileges.",
        "관리자 권한 요청을 시작하지 못했습니다.",
        "管理者権限を要求できませんでした。",
        "无法请求管理员权限。",
    ],
    SharePending => [
        "The previous sharing operation is still running. Check again shortly.",
        "이전 공유 작업이 진행 중입니다. 잠시 후 상태를 다시 확인하세요.",
        "前の共有操作が進行中です。しばらくしてから状態を確認してください。",
        "上一次共享操作仍在进行。请稍后重新检查状态。",
    ],
    Launcher => [
        "Could not confirm that the sharing process exited.",
        "공유 실행기 종료를 확인하지 못했습니다.",
        "共有プロセスの終了を確認できませんでした。",
        "无法确认共享进程是否已退出。",
    ],
    PendingUnknown => [
        "Could not confirm that the previous sharing operation finished. Check again shortly.",
        "이전 공유 작업 종료를 확인하지 못했습니다. 잠시 후 다시 확인하세요.",
        "前の共有操作の終了を確認できませんでした。しばらくしてから再確認してください。",
        "无法确认上一次共享操作是否已结束。请稍后再检查。",
    ],
    PendingDone => [
        "The previous operation finished. Review the refreshed shares and try again.",
        "이전 작업이 종료되었습니다. 새로 고친 공유 상태를 확인한 뒤 다시 시도하세요.",
        "前の操作が完了しました。更新された共有状態を確認して再試行してください。",
        "上一次操作已完成。请查看刷新后的共享状态并重试。",
    ],
    CheckShare => [
        "Check the share name.",
        "공유 이름을 확인하세요.",
        "共有名を確認してください。",
        "请检查共享名称。",
    ],
    CleanupFailed => [
        "Sharing stopped, but the firewall rule could not be removed. Check the rule.",
        "공유는 중지했지만 방화벽 규칙 정리에 실패했습니다. 다시 확인해 주세요.",
        "共有は停止しましたが、ファイアウォール規則を削除できませんでした。規則を確認してください。",
        "已停止共享，但未能删除防火墙规则。请检查该规则。",
    ],
    Unverified => [
        "This PC could not be verified on the current tailnet. Refresh and try again.",
        "현재 테일넷에서 확인된 PC가 아닙니다. 새로고침 후 다시 시도하세요.",
        "現在のテイルネットでこの PC を確認できません。更新して再試行してください。",
        "无法在当前 Tailnet 中验证此电脑。请刷新后重试。",
    ],
    Busy => [
        "Open files prevent disconnection. Close them and try again.",
        "열린 파일이 있어 연결을 끊지 못했습니다. 파일을 닫고 다시 시도하세요.",
        "開いているファイルがあるため切断できません。ファイルを閉じて再試行してください。",
        "有文件正在使用，无法断开连接。请关闭文件后重试。",
    ],
    BadTarget => [
        "Invalid PC address or share name.",
        "PC 주소 또는 공유 이름이 올바르지 않습니다.",
        "PC のアドレスまたは共有名が無効です。",
        "电脑地址或共享名称无效。",
    ],
    TsMissing => [
        "Tailscale was not found.",
        "테일스케일을 찾지 못했습니다.",
        "Tailscale が見つかりません。",
        "找不到 Tailscale。",
    ],
    TsAccess => [
        "Check your permission to run Tailscale.",
        "테일스케일 실행 권한을 확인하세요.",
        "Tailscale の実行権限を確認してください。",
        "请检查运行 Tailscale 的权限。",
    ],
    TsLogin => [
        "Sign in to Tailscale or get this device approved.",
        "테일스케일 로그인 또는 기기 승인이 필요합니다.",
        "Tailscale へのサインインまたはデバイスの承認が必要です。",
        "请登录 Tailscale 或获取设备批准。",
    ],
    TsTimeout => [
        "Tailscale is taking longer than expected to respond.",
        "테일스케일 응답이 지연되고 있습니다.",
        "Tailscale の応答に時間がかかっています。",
        "Tailscale 响应延迟。",
    ],
    TsParse => [
        "Could not read Tailscale status.",
        "테일스케일 상태를 확인하지 못했습니다.",
        "Tailscale の状態を確認できませんでした。",
        "无法读取 Tailscale 状态。",
    ],
    LocalShares => [
        "Could not list local shares.",
        "내 공유 목록을 확인하지 못했습니다.",
        "この PC の共有一覧を取得できませんでした。",
        "无法获取本机共享列表。",
    ],
    WriteBlocked => [
        "Changes are paused to protect your settings. Check the settings file and permissions, then restart the app.",
        "원본 설정 보호를 위해 변경을 중지했습니다. 설정 파일과 접근 권한을 확인한 뒤 앱을 다시 시작하세요.",
        "設定を保護するため変更を停止しました。設定ファイルと権限を確認し、アプリを再起動してください。",
        "为保护原设置，已暂停更改。请检查设置文件和访问权限后重启应用。",
    ],
    UnmanagedDrive => [
        "This app does not manage the drive.",
        "앱에서 관리하는 드라이브가 아닙니다.",
        "このドライブはアプリの管理対象外です。",
        "此驱动器不由本应用管理。",
    ],
    TargetChanged => [
        "The drive now points to a different location.",
        "드라이브 연결 대상이 변경되었습니다.",
        "ドライブの接続先が変更されました。",
        "驱动器的连接目标已更改。",
    ],
    VerifyDrive => [
        "Could not verify the drive connection. Refresh and try again.",
        "드라이브 연결을 확인할 수 없습니다. 새로고침 후 다시 시도하세요.",
        "ドライブの接続を確認できませんでした。更新して再試行してください。",
        "无法验证驱动器连接。请刷新后重试。",
    ],
    VerifySavedPeer => [
        "Could not verify the saved PC. Check the target and register it again.",
        "저장된 PC의 신원을 확인할 수 없습니다. 대상을 확인해 다시 등록하세요.",
        "保存済みの PC を識別できません。接続先を確認して再登録してください。",
        "无法验证已保存的电脑。请检查目标后重新添加。",
    ],
    OtherPeer => [
        "This connection belongs to a different PC. Remove the saved entry first.",
        "다른 PC에 저장된 연결입니다. 기존 항목을 먼저 지워 주세요.",
        "別の PC 用の接続です。先に保存済みの項目を削除してください。",
        "此连接属于另一台电脑。请先删除已保存的条目。",
    ],
    UseLetterAction => [
        "Use the change drive letter option for a connected drive.",
        "연결된 드라이브의 문자 변경 기능을 사용하세요.",
        "接続中のドライブにはドライブ文字の変更機能を使ってください。",
        "请使用更改驱动器号功能来修改已连接的驱动器。",
    ],
    Reserved => [
        "That drive letter is in use or reserved.",
        "선택한 드라이브 문자가 사용 중이거나 예약되어 있습니다.",
        "このドライブ文字は使用中または予約済みです。",
        "所选驱动器号已被使用或保留。",
    ],
    NoLetters => [
        "No drive letters are available.",
        "사용 가능한 드라이브 문자가 없습니다.",
        "使用できるドライブ文字がありません。",
        "没有可用的驱动器号。",
    ],
    NoMount => [
        "No saved connection was found.",
        "저장된 연결이 없습니다.",
        "保存済みの接続が見つかりません。",
        "找不到已保存的连接。",
    ],
    OnlineRequired => [
        "Change the connected drive’s letter when the PC is online.",
        "PC가 온라인일 때 연결된 드라이브의 문자를 변경하세요.",
        "PC がオンラインのときに接続中のドライブ文字を変更してください。",
        "请在电脑在线时更改已连接的驱动器号。",
    ],
    CancelLetter => [
        "Could not disconnect the new drive letter either.",
        "새 문자 연결도 해제하지 못했습니다.",
        "新しいドライブ文字も切断できませんでした。",
        "也无法断开新驱动器号的连接。",
    ],
    Restored => [
        "The original drive letter was restored.",
        "기존 문자로 복구했습니다.",
        "元のドライブ文字に復元しました。",
        "已恢复原驱动器号。",
    ],
    RestoreFailed => [
        "The original drive letter was kept, but reconnection failed.",
        "기존 문자는 유지했지만 다시 연결하지 못했습니다.",
        "元のドライブ文字を保持しましたが、再接続できませんでした。",
        "已保留原驱动器号，但无法重新连接。",
    ],
    DeleteCredential => [
        "Could not delete saved credentials.",
        "저장된 계정을 삭제하지 못했습니다.",
        "保存済みの資格情報を削除できませんでした。",
        "无法删除已保存的凭据。",
    ],
    EndSession => [
        "Could not end the sign-in session.",
        "로그인 세션을 해제하지 못했습니다.",
        "ログインセッションを終了できませんでした。",
        "无法结束登录会话。",
    ],
    LetterRange => [
        "Choose a drive letter from D to Z.",
        "D부터 Z까지의 드라이브 문자를 선택하세요.",
        "D から Z のドライブ文字を選択してください。",
        "请选择 D 到 Z 之间的驱动器号。",
    ],
    AppLocation => [
        "Could not locate the running app.",
        "현재 실행 파일 위치를 확인할 수 없습니다.",
        "実行中のアプリの場所を確認できませんでした。",
        "无法确定当前程序的位置。",
    ],
    StartupPath => [
        "Could not read the startup path.",
        "자동 시작 경로를 읽지 못했습니다.",
        "自動起動のパスを読み取れませんでした。",
        "无法读取自动启动路径。",
    ],
    StartupLength => [
        "The startup path is too long.",
        "자동 시작 경로가 너무 깁니다.",
        "自動起動のパスが長すぎます。",
        "自动启动路径过长。",
    ],
    EnableStartup => [
        "Could not enable automatic startup.",
        "자동 시작을 등록하지 못했습니다.",
        "自動起動を有効にできませんでした。",
        "无法启用自动启动。",
    ],
    DisableStartup => [
        "Could not disable automatic startup.",
        "자동 시작을 해제하지 못했습니다.",
        "自動起動を無効にできませんでした。",
        "无法禁用自动启动。",
    ],
    VerifyStartup => [
        "Could not verify the startup setting.",
        "자동 시작 변경 결과를 확인하지 못했습니다.",
        "自動起動の設定を確認できませんでした。",
        "无法验证自动启动设置。",
    ],
    Delayed => [
        "Changes were applied. Refreshing the status is taking longer than expected.",
        "변경은 적용됐으나 최신 상태 확인이 지연 중입니다.",
        "変更を適用しました。状態の更新に時間がかかっています。",
        "更改已应用，状态刷新延迟。",
    ],
    NotReady => [
        "Connect to Tailscale and wait for this PC’s IPv4 address before trying again.",
        "테일스케일을 연결하고 이 PC의 IPv4 주소가 확인된 후 다시 시도하세요.",
        "Tailscale に接続し、この PC の IPv4 アドレスを確認できてから再試行してください。",
        "请连接 Tailscale，待本机 IPv4 地址确认后重试。",
    ],
    InternalError => [
        "Could not complete the operation. Try again.",
        "작업을 완료하지 못했습니다. 다시 시도하세요.",
        "操作を完了できませんでした。再試行してください。",
        "无法完成操作。请重试。",
    ],
    RefreshPending => [
        "The status check is taking longer than expected. Results will appear automatically.",
        "상태 확인이 지연되고 있습니다. 완료되면 자동으로 반영됩니다.",
        "状態の確認に時間がかかっています。完了すると自動で反映されます。",
        "状态检查用时较长。完成后将自动更新。",
    ],
    ShareAccess => [
        "Check your access to the share.",
        "공유 접근 권한을 확인하세요.",
        "共有へのアクセス権を確認してください。",
        "请检查共享访问权限。",
    ],
    AccountSaved => [
        "Credentials saved.",
        "계정을 저장했습니다.",
        "資格情報を保存しました。",
        "已保存凭据。",
    ],
    AccountSaveFailed => [
        "Could not save credentials.",
        "계정 저장에 실패했습니다.",
        "資格情報を保存できませんでした。",
        "无法保存凭据。",
    ],
    AccountNotSaved => [
        "Credentials were not saved.",
        "계정은 저장하지 않았습니다.",
        "資格情報は保存していません。",
        "未保存凭据。",
    ],
    SignedIn => [
        "Signed in.",
        "로그인했습니다.",
        "サインインしました。",
        "已登录。",
    ],
    LoginSaveFailed => [
        "Signed in, but could not save credentials.",
        "로그인했지만 계정을 저장하지 못했습니다.",
        "サインインしましたが、資格情報を保存できませんでした。",
        "已登录，但无法保存凭据。",
    ],
    RefreshIdentity => [
        "Verify the PC again, then refresh the share list.",
        "PC 정보를 다시 확인한 뒤 공유 목록을 새로고침하세요.",
        "PC の情報を再確認し、共有一覧を更新してください。",
        "请重新验证电脑信息后刷新共享列表。",
    ],
    InvalidLetter => [
        "Invalid drive letter.",
        "올바르지 않은 드라이브 문자입니다.",
        "ドライブ文字が無効です。",
        "驱动器号无效。",
    ],
    Explorer => [
        "Could not open File Explorer.",
        "탐색기를 열지 못했습니다.",
        "エクスプローラーを開けませんでした。",
        "无法打开文件资源管理器。",
    ],
    ShareBusy => [
        "Another sharing operation is in progress.",
        "다른 공유 작업이 진행 중입니다.",
        "別の共有操作が進行中です。",
        "另一项共享操作正在进行。",
    ],
    ShareInterrupted => [
        "The previous sharing operation ended unexpectedly. Check the shares and restart the app.",
        "이전 공유 작업이 비정상 종료되었습니다. 실제 공유 상태를 확인하고 앱을 다시 시작하세요.",
        "前の共有操作が異常終了しました。共有状態を確認してアプリを再起動してください。",
        "上一次共享操作意外终止。请检查共享状态并重启应用。",
    ],
    PickFolder => [
        "Choose a folder to share",
        "공유할 폴더 선택",
        "共有するフォルダーを選択",
        "选择要共享的文件夹",
    ],
    ReadFolder => [
        "Could not read the folder path.",
        "폴더 경로를 읽을 수 없습니다.",
        "フォルダーのパスを読み取れませんでした。",
        "无法读取文件夹路径。",
    ],
    UnmanagedShare => [
        "This app can only change Windows shares it manages.",
        "이 앱이 관리하지 않는 Windows 공유는 변경할 수 없습니다.",
        "このアプリで管理している Windows 共有のみ変更できます。",
        "只能更改由本应用管理的 Windows 共享。",
    ],
    ShareChanged => [
        "The share path changed. The operation was stopped.",
        "공유 경로가 변경되어 작업을 중단했습니다.",
        "共有パスが変更されたため、操作を中止しました。",
        "共享路径已更改，操作已停止。",
    ],
    MissingIdentity => [
        "Existing shares without a folder ID can only be viewed.",
        "폴더 식별 정보가 없는 기존 공유는 조회만 가능합니다.",
        "フォルダー識別情報のない既存の共有は表示のみ可能です。",
        "缺少文件夹标识的现有共享只能查看。",
    ],
    DifferentFolder => [
        "This is a different folder. Check the share target.",
        "기존과 다른 폴더입니다. 공유 대상을 다시 확인하세요.",
        "以前と異なるフォルダーです。共有対象を確認してください。",
        "文件夹与之前不同。请检查共享目标。",
    ],
    BadShareName => [
        "Invalid share name.",
        "사용할 수 없는 공유 이름입니다.",
        "使用できない共有名です。",
        "共享名称无效。",
    ],
    ShareCancelled => [
        "Sharing operation cancelled.",
        "공유 작업을 취소했습니다.",
        "共有操作をキャンセルしました。",
        "已取消共享操作。",
    ],
    ShareTimeout => [
        "The sharing operation is taking longer than expected. Check the share before trying again.",
        "공유 작업 응답이 지연되고 있습니다. 실제 공유 상태를 확인한 뒤 다시 시도하세요.",
        "共有操作に時間がかかっています。共有状態を確認してから再試行してください。",
        "共享操作响应延迟。请先检查共享状态再重试。",
    ],
    VerifyCreated => [
        "Could not confirm that Windows created the share.",
        "Windows에서 공유 생성을 확인하지 못했습니다.",
        "Windows での共有作成を確認できませんでした。",
        "无法确认 Windows 是否已创建共享。",
    ],
    AclUnknown => [
        "Share applied. The actual permissions could not be verified.",
        "공유를 적용했으나 실제 권한은 미확인 상태입니다.",
        "共有を適用しましたが、実際の権限は未確認です。",
        "已应用共享，但尚未验证实际权限。",
    ],
    OtherWriters => [
        "Share applied. Other accounts also have write access.",
        "공유를 적용했습니다. 다른 계정에도 쓰기 권한이 있습니다.",
        "共有を適用しました。他のアカウントにも書き込み権限があります。",
        "已应用共享。其他账号也有写入权限。",
    ],
    OtherRules => [
        "Share applied. Other firewall rules also allow file sharing.",
        "공유를 적용했습니다. 다른 방화벽 규칙도 파일 공유를 허용합니다.",
        "共有を適用しました。他のファイアウォール規則でもファイル共有が許可されています。",
        "已应用共享。其他防火墙规则也允许文件共享。",
    ],
    ShareApplied => [
        "Sharing settings applied.",
        "공유 설정을 적용했습니다.",
        "共有設定を適用しました。",
        "已应用共享设置。",
    ],
    ShareRemains => [
        "The share still exists, so its settings were kept.",
        "공유가 남아 있어 설정을 유지했습니다.",
        "共有が残っているため設定を保持しました。",
        "共享仍然存在，已保留设置。",
    ],
    ShareStopped => [
        "Sharing stopped.",
        "공유를 중지했습니다.",
        "共有を停止しました。",
        "已停止共享。",
    ],
    ShareSaveFailed => [
        "The Windows share changed, but the settings could not be saved.",
        "Windows 공유는 변경되었지만 설정을 저장하지 못했습니다.",
        "Windows の共有は変更されましたが、設定を保存できませんでした。",
        "Windows 共享已更改，但未能保存设置。",
    ],
    SelectionChanged => [
        "The selected folder changed. Select it again.",
        "선택한 폴더가 달라졌습니다. 다시 선택하세요.",
        "選択したフォルダーが変更されました。選び直してください。",
        "所选文件夹已更改。请重新选择。",
    ],
    InvalidFolder => [
        "Invalid folder path.",
        "폴더 경로가 올바르지 않습니다.",
        "フォルダーのパスが無効です。",
        "文件夹路径无效。",
    ],
    MissingManagedShare => [
        "This share no longer exists. Select Stop sharing to remove its saved entry.",
        "현재 공유가 없습니다. 공유 중지를 눌러 관리 기록을 정리하세요.",
        "共有がありません。「共有を停止」で管理記録を削除してください。",
        "此共享已不存在。请选择“停止共享”清除管理记录。",
    ],
    InstanceFailed => [
        "Could not check whether TailnetMount is running. Try again shortly.",
        "TailnetMount 실행 여부를 확인할 수 없습니다. 잠시 후 다시 실행하세요.",
        "TailnetMount の起動状態を確認できませんでした。しばらくしてから再試行してください。",
        "无法确认 TailnetMount 是否正在运行。请稍后重试。",
    ],
    Open => [
        "Open TailnetMount",
        "TailnetMount 열기",
        "TailnetMount を開く",
        "打开 TailnetMount",
    ],
    Quit => [
        "Quit",
        "종료",
        "終了",
        "退出",
    ],
    IconMissing => [
        "The app icon was not found.",
        "아이콘을 찾을 수 없습니다.",
        "アプリのアイコンが見つかりません。",
        "找不到应用图标。",
    ],
    LaunchFailed => [
        "Could not start TailnetMount. Check the installation.",
        "TailnetMount를 시작하지 못했습니다. 설치 상태를 확인하세요.",
        "TailnetMount を起動できませんでした。インストール状況を確認してください。",
        "无法启动 TailnetMount。请检查安装状态。",
    ],
    ListFailed => [
        "Could not load shares.",
        "공유 목록을 가져오지 못했습니다.",
        "共有一覧を取得できませんでした。",
        "无法获取共享列表。",
    ],
    RetryList => [
        "Refresh the list and try again.",
        "목록을 다시 조회하세요.",
        "一覧を更新して再試行してください。",
        "请刷新列表后重试。",
    ],
    WindowsError => [
        "Windows error",
        "Windows 오류",
        "Windows エラー",
        "Windows 错误",
    ],
    InvalidLink => [
        "This link is not allowed.",
        "허용되지 않은 링크입니다.",
        "このリンクは許可されていません。",
        "不允许打开此链接。",
    ],
    BrowserFailed => [
        "Could not open the default browser.",
        "기본 브라우저를 열지 못했습니다.",
        "既定のブラウザーを開けませんでした。",
        "无法打开默认浏览器。",
    ],
    SecurityStoreBlocked => [
        "Security policy verification failed. Connections and sharing changes are paused to keep access locked.",
        "보안 정책 검증에 실패해 접근을 보호하도록 연결과 공유 변경을 중단했습니다.",
        "セキュリティポリシーの検証に失敗したため、保護のため接続と共有の変更を停止しました。",
        "安全策略验证失败。为保护访问安全，已暂停连接和共享更改。",
    ],
    SecurityStoreSave => [
        "Could not save the encrypted security policy.",
        "암호화된 보안 정책을 저장하지 못했습니다.",
        "暗号化されたセキュリティポリシーを保存できませんでした。",
        "无法保存加密的安全策略。",
    ],
    PeerBlocked => [
        "This PC is blocked by your security policy. Unblock it before connecting.",
        "보안 정책에 의해 차단된 PC입니다. 연결하려면 먼저 차단을 해제하세요.",
        "セキュリティポリシーによりブロックされた PC です。接続する前にブロックを解除してください。",
        "此电脑已被安全策略拦截。连接前请先解除拦截。",
    ],
    FirewallSynced => [
        "The SMB firewall access policy has been updated.",
        "SMB 방화벽 접근 정책을 적용했습니다.",
        "SMB ファイアウォールのアクセス制御を更新しました。",
        "已更新 SMB 防火墙访问策略。",
    ],
    NoSharesToSync => [
        "There are no managed shared folders requiring firewall synchronization.",
        "방화벽 정책을 적용할 관리 공유 폴더가 없습니다.",
        "ファイアウォール設定を同期する管理共有フォルダーはありません。",
        "没有需要同步防火墙策略的受管理共享文件夹。",
    ],
    EmergencyLockTray => [
        "Emergency Lock (Stop All Shares)",
        "긴급 잠금 (모든 공유 중지)",
        "緊急ロック（すべての共有を停止）",
        "紧急锁定（停止所有共享）",
    ],
    EmergencyLocked => [
        "Emergency lock finished. Managed shares, active sessions, and SMB firewall rules were stopped.",
        "긴급 잠금을 완료했습니다. 관리 공유, 활성 세션, SMB 방화벽 규칙을 모두 중단했습니다.",
        "緊急ロックを完了しました。管理共有、接続中セッション、SMB ファイアウォール規則をすべて停止しました。",
        "已完成紧急锁定。已停止受管理共享、活动会话和 SMB 防火墙规则。",
    ],
    EmergencyLockPartial => [
        "Managed shares were stopped, but the SMB firewall rule may still be active. Retry cleanup.",
        "관리 공유는 중지했지만 SMB 방화벽 규칙이 남아 있을 수 있습니다. 방화벽 정리를 다시 시도하세요.",
        "管理共有は停止しましたが、SMB ファイアウォール規則が残っている可能性があります。再試行してください。",
        "已停止受管理共享，但 SMB 防火墙规则可能仍处于活动状态，请重试清理。",
    ],
    EmergencyLockSharesPartial => [
        "Some managed shares could not be stopped during emergency lock. Check Share Folders and retry.",
        "긴급 잠금 중 일부 관리 공유를 중지하지 못했습니다. 공유 목록을 확인하고 다시 시도하세요.",
        "緊急ロック中に一部の管理共有を停止できませんでした。共有一覧を確認して再試行してください。",
        "紧急锁定期间未能停止部分受管理共享。请检查共享列表后重试。",
    ],
    PolicyLimit => [
        "The access control policy limit (64 devices) has been reached.",
        "접근 제어 정책 한도(최대 64대)에 도달했습니다.",
        "アクセス制御ポリシーの上限（最大 64 台）に達しました。",
        "已达到访问控制策略上限（最多 64 台设备）。",
    ],
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_prefixes_and_exact_ipc_codes() {
        for (code, name, locale) in [
            ("en", "en-US", Locale::En),
            ("ko", "ko-KR", Locale::Ko),
            ("ja", "JA-jp", Locale::Ja),
            ("zh", "zh-Hans-CN", Locale::Zh),
        ] {
            assert_eq!(parse(code), locale);
            assert_eq!(windows_locale(name), locale);
        }
        for invalid in ["", "ko-KR", "JA", "zh_CN", "fr", "日"] {
            assert_eq!(parse(invalid), Locale::En);
        }
        assert_eq!(windows_locale(""), Locale::En);
        assert_eq!(windows_locale("fr-FR"), Locale::En);
    }

    #[test]
    fn every_message_has_four_safe_translations() {
        for locale in [Locale::En, Locale::Ko, Locale::Ja, Locale::Zh] {
            for &key in Msg::ALL {
                let text = key.text(locale);
                assert!(!text.trim().is_empty(), "{key:?} {locale:?}");
                assert!(!text.contains(['{', '}', '\\']), "{key:?} {locale:?}");
                if locale != Locale::En {
                    assert_ne!(text, key.text(Locale::En), "{key:?} {locale:?}");
                }
            }
        }
        assert_eq!(Msg::Quit.text(Locale::En), "Quit");
        assert_eq!(Msg::Quit.text(Locale::Ko), "종료");
        assert_eq!(Msg::Quit.text(Locale::Ja), "終了");
        assert_eq!(Msg::Quit.text(Locale::Zh), "退出");
    }
}
