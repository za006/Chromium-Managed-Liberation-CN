param([string]$PassedAppDir = "")

# 1. 精准锁定当前真实目录（兼容 MinISE 内存调试、直接运行 PS1、以及 IExpress 打包 EXE 同级解压目录）
function Get-CurrentScriptDir {
    if (-not [string]::IsNullOrWhiteSpace($PassedAppDir) -and (Test-Path -LiteralPath $PassedAppDir)) {
        return $PassedAppDir
    }

    $dir = $PSScriptRoot
    if ([string]::IsNullOrWhiteSpace($dir) -and $PSCommandPath) {
        $dir = [System.IO.Path]::GetDirectoryName($PSCommandPath)
    }
    if ([string]::IsNullOrWhiteSpace($dir) -and $MyInvocation.MyCommand.Path) {
        $dir = [System.IO.Path]::GetDirectoryName($MyInvocation.MyCommand.Path)
    }

    if (-not [string]::IsNullOrWhiteSpace($dir) -and ($dir -match "\\AppData\\Local\\Temp")) {
        try {
            $currId = $PID
            $shells = @("explorer", "cmd", "powershell", "pwsh", "conhost", "windowsterminal", "minise", "powershell_ise", "code", "svchost", "services")
            for ($i = 0; $i -lt 5; $i++) {
                $procInfo = Get-CimInstance Win32_Process -Filter "ProcessId = $currId" -ErrorAction SilentlyContinue
                if (-not $procInfo -or -not $procInfo.ParentProcessId) { break }
                $currId = $procInfo.ParentProcessId
                $parentProc = Get-Process -Id $currId -ErrorAction SilentlyContinue
                if ($parentProc -and $parentProc.Path) {
                    $pName = [System.IO.Path]::GetFileNameWithoutExtension($parentProc.Path).ToLower()
                    if ($shells -notcontains $pName) {
                        return [System.IO.Path]::GetDirectoryName($parentProc.Path)
                    }
                }
            }
        } catch {}
    }

    if (-not [string]::IsNullOrWhiteSpace($dir)) {
        return $dir
    }

    $editorBase = [System.AppDomain]::CurrentDomain.BaseDirectory.TrimEnd('\')
    if (-not [string]::IsNullOrWhiteSpace($editorBase) -and (Test-Path -LiteralPath (Join-Path $editorBase "small5.ps1"))) {
        return $editorBase
    }

    return (Get-Location).Path
}

$AppDir = Get-CurrentScriptDir

# 2. 自动检查并请求管理员权限
$currentPrincipal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $currentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    if ($PSCommandPath) {
        Start-Process -FilePath "powershell.exe" -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -PassedAppDir `"$AppDir`"" -Verb RunAs
        exit
    }
}

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

# 开启 Win10/11 高 DPI 缩放感知
$dpiCode = @"
using System;
using System.Runtime.InteropServices;
public class DpiHelper {
    [DllImport("user32.dll")]
    public static extern bool SetProcessDPIAware();
}
"@
Add-Type -TypeDefinition $dpiCode -ErrorAction SilentlyContinue
[DpiHelper]::SetProcessDPIAware() | Out-Null
[System.Windows.Forms.Application]::EnableVisualStyles()

# 3. 备份目录配置（严格跟随真实同级目录，按需创建）
$BackupDir = Join-Path -Path $AppDir -ChildPath "Policy_Backups"

function Backup-RegistryBranch {
    param([string]$RawRegPath)
    if ([string]::IsNullOrWhiteSpace($RawRegPath)) { return }
    if (-not (Test-Path -LiteralPath $BackupDir)) {
        New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null
    }
    $timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
    $safeName = ($RawRegPath -replace '[\\:]', '_')
    $outFile = Join-Path -Path $BackupDir -ChildPath "${safeName}_${timestamp}.reg"
    Start-Process -FilePath "reg.exe" -ArgumentList "export `"$RawRegPath`" `"$outFile`" /y" -WindowStyle Hidden -Wait
}

# 4. 常见策略中文译名、风险评估与推荐动作字典
# 【DIY 扩展格式】：
# "原始键值名" = @{ Name = "中文译名"; Risk = "风险/分类"; RecType = "Delete 或 DWORD:0"; RecDesc = "推荐说明" }
$PolicyDict = @{
    # --- 加密 DNS 与网络类（Rytunex / 网络加速工具高频写入） ---
    "DnsOverHttpsMode"                        = @{ Name = "安全 DNS (DoH) 加密模式"; Risk = "常见优化项 (网络/DNS)"; RecType = "Delete"; RecDesc = "删除以交回浏览器自行设置" }
    "DnsOverHttpsTemplates"                   = @{ Name = "安全 DNS (DoH) 自定义服务器模板"; Risk = "常见优化项 (网络/DNS)"; RecType = "Delete"; RecDesc = "删除自定义 DoH 地址" }
    "BuiltInDnsClientEnabled"                 = @{ Name = "内置异步 DNS 客户端开关"; Risk = "常见优化项 (网络)"; RecType = "Delete"; RecDesc = "删除恢复默认" }
    "QUICAllowed"                             = @{ Name = "HTTP/3 (QUIC) 协议开关"; Risk = "常见优化项 (网络)"; RecType = "Delete"; RecDesc = "删除恢复默认启用" }

    # --- 隐私、遥测与后台驻留类（Optimizer / WinUtil / Rytunex 高频写入） ---
    "BackgroundModeEnabled"                   = @{ Name = "关闭浏览器后允许后台运行"; Risk = "常见优化项 (性能)"; RecType = "DWORD:0"; RecDesc = "设为 0 (禁止后台驻留)" }
    "MetricsReportingEnabled"                 = @{ Name = "发送使用情况与崩溃诊断数据"; Risk = "常见优化项 (隐私)"; RecType = "DWORD:0"; RecDesc = "设为 0 (保护隐私)" }
    "UrlKeyedAnonymizedDataCollectionEnabled" = @{ Name = "匿名网址统计数据收集"; Risk = "常见优化项 (隐私)"; RecType = "DWORD:0"; RecDesc = "设为 0 (保护隐私)" }
    "DiagnosticData"                          = @{ Name = "Edge 诊断数据收集级别"; Risk = "常见优化项 (隐私)"; RecType = "DWORD:0"; RecDesc = "设为 0 (关闭诊断数据)" }
    "PersonalizationReportingEnabled"         = @{ Name = "Edge 个性化广告与体验报告"; Risk = "常见优化项 (隐私)"; RecType = "DWORD:0"; RecDesc = "设为 0 (关闭个性化追踪)" }
    "UserFeedbackAllowed"                     = @{ Name = "向微软/谷歌发送用户反馈"; Risk = "常见优化项 (隐私)"; RecType = "DWORD:0"; RecDesc = "设为 0 (禁用反馈收集)" }

    # --- Edge 专属界面精简与购物助手类 ---
    "HubsSidebarEnabled"                      = @{ Name = "Edge 右侧边栏与发现(Copilot)按钮"; Risk = "常见优化项 (Edge精简)"; RecType = "DWORD:0"; RecDesc = "设为 0 (隐藏侧边栏)" }
    "ShowRecommendationsEnabled"              = @{ Name = "Edge 新标签页推荐与推广内容"; Risk = "常见优化项 (Edge精简)"; RecType = "DWORD:0"; RecDesc = "设为 0 (减少推广干扰)" }
    "EdgeShoppingAssistantEnabled"            = @{ Name = "Edge 内置购物比价与优惠券助手"; Risk = "常见优化项 (Edge精简)"; RecType = "DWORD:0"; RecDesc = "设为 0 (关闭购物助手)" }
    "EdgeCollectionsEnabled"                  = @{ Name = "Edge 集锦功能开关"; Risk = "常见优化项 (Edge精简)"; RecType = "Delete"; RecDesc = "删除恢复默认" }
    "DefaultBrowserSettingEnabled"            = @{ Name = "强制检测/设为默认浏览器提示"; Risk = "常见优化项 (系统集成)"; RecType = "DWORD:0"; RecDesc = "设为 0 (关闭弹窗提示)" }
    "StartupBoostEnabled"                     = @{ Name = "Edge 启动增强 (开机后台预加载)"; Risk = "常见优化项 (性能)"; RecType = "DWORD:0"; RecDesc = "设为 0 (节省内存)" }

    # --- 更新、同步与账号类 ---
    "BrowserSignin"                           = @{ Name = "浏览器账号登录限制"; Risk = "常见优化项 (账号)"; RecType = "Delete"; RecDesc = "恢复允许正常登录" }
    "SyncDisabled"                            = @{ Name = "禁用书签与数据云同步"; Risk = "常见优化项 (账号)"; RecType = "Delete"; RecDesc = "恢复允许云同步" }
    "UpdateDefault"                           = @{ Name = "浏览器自动更新控制"; Risk = "常见优化项 (更新)"; RecType = "Delete"; RecDesc = "恢复自动更新保安全" }
    "PasswordManagerEnabled"                  = @{ Name = "内置密码管理器开关"; Risk = "低风险/自定义"; RecType = "Delete"; RecDesc = "恢复默认启用" }

    # --- 主页、搜索与插件劫持类（高危排查重点） ---
    "HomepageLocation"                        = @{ Name = "强制锁定浏览器主页"; Risk = "高危劫持特征"; RecType = "Delete"; RecDesc = "删除以解除主页锁定" }
    "HomepageIsNewTabPage"                    = @{ Name = "强制主页为新标签页"; Risk = "中风险/自定义"; RecType = "Delete"; RecDesc = "删除恢复默认" }
    "NewTabPageLocation"                      = @{ Name = "强制锁定新标签页网址"; Risk = "高危劫持特征"; RecType = "Delete"; RecDesc = "删除以解除标签页锁定" }
    "DefaultSearchProviderEnabled"            = @{ Name = "强制锁定默认搜索引擎"; Risk = "高危劫持特征"; RecType = "Delete"; RecDesc = "删除恢复默认" }
    "DefaultSearchProviderSearchURL"          = @{ Name = "篡改默认搜索查询地址"; Risk = "高危劫持特征"; RecType = "Delete"; RecDesc = "删除恢复默认" }
    "RestoreOnStartup"                        = @{ Name = "启动时打开行为锁定"; Risk = "中风险/劫持常见"; RecType = "Delete"; RecDesc = "删除恢复默认" }
    "RestoreOnStartupURLs"                    = @{ Name = "启动时强制打开指定网址列表"; Risk = "高危劫持特征"; RecType = "Delete"; RecDesc = "删除劫持网址列表" }
    "ExtensionInstallForcelist"               = @{ Name = "静默强制安装扩展程序列表"; Risk = "高危劫持特征"; RecType = "Delete"; RecDesc = "删除强制安装的扩展" }
    "ExtensionInstallBlocklist"               = @{ Name = "黑名单禁止安装指定扩展"; Risk = "低风险/限制"; RecType = "Delete"; RecDesc = "删除安装限制" }
}

# 5. 扫描目标注册表分支
$TargetPaths = @(
    @{ Browser = "Google Chrome";   Hive = "HKLM"; Path = "HKLM:\SOFTWARE\Policies\Google\Chrome"; RawReg = "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome" },
    @{ Browser = "Google Chrome";   Hive = "HKCU"; Path = "HKCU:\SOFTWARE\Policies\Google\Chrome"; RawReg = "HKEY_CURRENT_USER\SOFTWARE\Policies\Google\Chrome" },
    @{ Browser = "Microsoft Edge";  Hive = "HKLM"; Path = "HKLM:\SOFTWARE\Policies\Microsoft\Edge"; RawReg = "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Edge" },
    @{ Browser = "Microsoft Edge";  Hive = "HKCU"; Path = "HKCU:\SOFTWARE\Policies\Microsoft\Edge"; RawReg = "HKEY_CURRENT_USER\SOFTWARE\Policies\Microsoft\Edge" },
    @{ Browser = "Brave 浏览器";    Hive = "HKLM"; Path = "HKLM:\SOFTWARE\Policies\BraveSoftware\Brave"; RawReg = "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\BraveSoftware\Brave" },
    @{ Browser = "Brave 浏览器";    Hive = "HKCU"; Path = "HKCU:\SOFTWARE\Policies\BraveSoftware\Brave"; RawReg = "HKEY_CURRENT_USER\SOFTWARE\Policies\BraveSoftware\Brave" },
    @{ Browser = "360极速浏览器";   Hive = "HKLM"; Path = "HKLM:\SOFTWARE\Policies\360Chrome\Chrome"; RawReg = "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\360Chrome\Chrome" },
    @{ Browser = "360极速浏览器";   Hive = "HKCU"; Path = "HKCU:\SOFTWARE\Policies\360Chrome\Chrome"; RawReg = "HKEY_CURRENT_USER\SOFTWARE\Policies\360Chrome\Chrome" },
    @{ Browser = "QQ 浏览器";       Hive = "HKLM"; Path = "HKLM:\SOFTWARE\Policies\Tencent\QQBrowser"; RawReg = "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Tencent\QQBrowser" },
    @{ Browser = "CentBrowser";     Hive = "HKLM"; Path = "HKLM:\SOFTWARE\Policies\CentBrowser"; RawReg = "HKEY_LOCAL_MACHINE\SOFTWARE\Policies\CentBrowser" }
)

function Scan-OptimizationSoftware {
    $keywords = @("Optimizer", "Rytunex", "Rytunx", "WinUtil", "Winaero", "Dism++", "火绒", "360安全卫士", "腾讯电脑管家", "联想电脑管家", "鲁大师")
    $found = New-Object System.Collections.Generic.HashSet[string]
    
    $uninstallKeys = @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*"
    )
    foreach ($key in $uninstallKeys) {
        Get-ItemProperty $key -ErrorAction SilentlyContinue | ForEach-Object {
            $name = $_.DisplayName
            if ($name) {
                foreach ($kw in $keywords) {
                    if ($name -match [regex]::Escape($kw)) {
                        [void]$found.Add($kw)
                    }
                }
            }
        }
    }

    Get-AppxPackage -ErrorAction SilentlyContinue | ForEach-Object {
        $pkgName = $_.Name
        $pkgFull = $_.PackageFullName
        if ($pkgName -or $pkgFull) {
            foreach ($kw in $keywords) {
                if (($pkgName -match [regex]::Escape($kw)) -or ($pkgFull -match [regex]::Escape($kw))) {
                    [void]$found.Add("$kw (应用商店版)")
                }
            }
        }
    }

    if ($found.Count -gt 0) {
        return "【系统环境排查】检测到可能写入浏览器策略的软件：" + ($found -join "、") + "`r`n【排查建议】请先检查上述工具内的「浏览器隐私 / 防更新 / 主页锁定」选项，否则清理后可能再次生效。"
    } else {
        return "【系统环境排查】未在系统安装列表中发现 Optimizer / Rytunex 等常见第三方优化工具。`r`n【操作提示】可直接对下方扫描出的策略条目进行恢复默认或微调。"
    }
}

# 6. 构建主界面窗体
$form = New-Object System.Windows.Forms.Form
$form.Text = "浏览器「由组织托管」组策略中文体检与精细修复工具 v2.0"
$form.Size = New-Object System.Drawing.Size(1120, 760)
$form.MinimumSize = New-Object System.Drawing.Size(960, 660)
$form.StartPosition = "CenterScreen"
$form.Font = New-Object System.Drawing.Font("Microsoft YaHei UI", 9.5)
$form.BackColor = [System.Drawing.Color]::FromArgb(245, 247, 250)

# --- 顶部区域 ---
$topPanel = New-Object System.Windows.Forms.Panel
$topPanel.Dock = "Top"
$topPanel.Height = 155
$topPanel.BackColor = [System.Drawing.Color]::White
$form.Controls.Add($topPanel)

$btnScan = New-Object System.Windows.Forms.Button
$btnScan.Text = "开始全面体检扫描"
$btnScan.Location = New-Object System.Drawing.Point(16, 14)
$btnScan.Size = New-Object System.Drawing.Size(210, 44)
$btnScan.BackColor = [System.Drawing.Color]::FromArgb(0, 120, 215)
$btnScan.ForeColor = [System.Drawing.Color]::White
$btnScan.FlatStyle = "Flat"
$btnScan.Font = New-Object System.Drawing.Font("Microsoft YaHei UI", 10, [System.Drawing.FontStyle]::Bold)
$topPanel.Controls.Add($btnScan)

$lblSummary = New-Object System.Windows.Forms.Label
$lblSummary.Text = "准备就绪：当前工作目录 [$AppDir]"
$lblSummary.Location = New-Object System.Drawing.Point(242, 14)
$lblSummary.Size = New-Object System.Drawing.Size(850, 44)
$lblSummary.Anchor = "Top, Left, Right"
$lblSummary.TextAlign = "MiddleLeft"
$lblSummary.ForeColor = [System.Drawing.Color]::FromArgb(50, 50, 50)
$topPanel.Controls.Add($lblSummary)

$txtEnvAlert = New-Object System.Windows.Forms.TextBox
$txtEnvAlert.Multiline = $true
$txtEnvAlert.ReadOnly = $true
$txtEnvAlert.BorderStyle = "FixedSingle"
$txtEnvAlert.Location = New-Object System.Drawing.Point(16, 70)
$txtEnvAlert.Size = New-Object System.Drawing.Size(1072, 72)
$txtEnvAlert.Anchor = "Top, Left, Right"
$txtEnvAlert.BackColor = [System.Drawing.Color]::FromArgb(255, 248, 230)
$txtEnvAlert.ForeColor = [System.Drawing.Color]::FromArgb(140, 90, 0)
$txtEnvAlert.Text = "【系统环境排查】等待扫描...`r`n【排查建议】等待扫描结果..."
$topPanel.Controls.Add($txtEnvAlert)

# --- 底部双排操作区 ---
$bottomPanel = New-Object System.Windows.Forms.TableLayoutPanel
$bottomPanel.Dock = "Bottom"
$bottomPanel.Height = 126
$bottomPanel.ColumnCount = 3
$bottomPanel.RowCount = 2
$bottomPanel.BackColor = [System.Drawing.Color]::White
$bottomPanel.Padding = New-Object System.Windows.Forms.Padding(16, 12, 16, 14)
[void]$bottomPanel.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Percent, 26)))
[void]$bottomPanel.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Percent, 50)))
[void]$bottomPanel.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Percent, 24)))
[void]$bottomPanel.RowStyles.Add((New-Object System.Windows.Forms.RowStyle([System.Windows.Forms.SizeType]::Percent, 50)))
[void]$bottomPanel.RowStyles.Add((New-Object System.Windows.Forms.RowStyle([System.Windows.Forms.SizeType]::Percent, 50)))
$form.Controls.Add($bottomPanel)

# 第一排 3 个按钮
$btnRestoreAll = New-Object System.Windows.Forms.Button
$btnRestoreAll.Text = "一键恢复全部默认"
$btnRestoreAll.Dock = "Fill"
$btnRestoreAll.Margin = New-Object System.Windows.Forms.Padding(0, 0, 10, 8)
$btnRestoreAll.BackColor = [System.Drawing.Color]::FromArgb(40, 167, 69)
$btnRestoreAll.ForeColor = [System.Drawing.Color]::White
$btnRestoreAll.FlatStyle = "Flat"
$bottomPanel.Controls.Add($btnRestoreAll, 0, 0)

$btnCallBat = New-Object System.Windows.Forms.Button
$btnCallBat.Text = "调用同目录全清脚本 (delete_chrome_policies.bat)"
$btnCallBat.Dock = "Fill"
$btnCallBat.Margin = New-Object System.Windows.Forms.Padding(0, 0, 10, 8)
$btnCallBat.BackColor = [System.Drawing.Color]::FromArgb(220, 53, 69)
$btnCallBat.ForeColor = [System.Drawing.Color]::White
$btnCallBat.FlatStyle = "Flat"
$bottomPanel.Controls.Add($btnCallBat, 1, 0)

$btnOpenBackup = New-Object System.Windows.Forms.Button
$btnOpenBackup.Text = "查看备份目录"
$btnOpenBackup.Dock = "Fill"
$btnOpenBackup.Margin = New-Object System.Windows.Forms.Padding(0, 0, 0, 8)
$btnOpenBackup.BackColor = [System.Drawing.Color]::FromArgb(235, 238, 242)
$btnOpenBackup.ForeColor = [System.Drawing.Color]::FromArgb(40, 40, 40)
$btnOpenBackup.FlatStyle = "Flat"
$bottomPanel.Controls.Add($btnOpenBackup, 2, 0)

# 第二排：左侧2列放倒计时生效主按钮，第3列放【取消自动生效】小按钮
$btnGpupdate = New-Object System.Windows.Forms.Button
$btnGpupdate.Text = "刷新组策略并重启资源管理器（清理后点此立即生效）"
$btnGpupdate.Dock = "Fill"
$btnGpupdate.Margin = New-Object System.Windows.Forms.Padding(0, 0, 10, 0)
$btnGpupdate.BackColor = [System.Drawing.Color]::FromArgb(73, 80, 87)
$btnGpupdate.ForeColor = [System.Drawing.Color]::White
$btnGpupdate.FlatStyle = "Flat"
$btnGpupdate.Font = New-Object System.Drawing.Font("Microsoft YaHei UI", 10, [System.Drawing.FontStyle]::Bold)
$bottomPanel.Controls.Add($btnGpupdate, 0, 1)
$bottomPanel.SetColumnSpan($btnGpupdate, 2)

$btnCancelAuto = New-Object System.Windows.Forms.Button
$btnCancelAuto.Text = "暂无待生效任务"
$btnCancelAuto.Enabled = $false
$btnCancelAuto.Dock = "Fill"
$btnCancelAuto.Margin = New-Object System.Windows.Forms.Padding(0)
$btnCancelAuto.BackColor = [System.Drawing.Color]::FromArgb(245, 246, 248)
$btnCancelAuto.ForeColor = [System.Drawing.Color]::FromArgb(130, 130, 130)
$btnCancelAuto.FlatStyle = "Flat"
$bottomPanel.Controls.Add($btnCancelAuto, 2, 1)

# --- 中部策略表格 ---
$grid = New-Object System.Windows.Forms.DataGridView
$grid.Dock = "Fill"
$grid.BackgroundColor = [System.Drawing.Color]::White
$grid.BorderStyle = "None"
$grid.AllowUserToAddRows = $false
$grid.AllowUserToDeleteRows = $false
$grid.ReadOnly = $true
$grid.RowHeadersVisible = $false
$grid.SelectionMode = "FullRowSelect"
$grid.AutoSizeColumnsMode = "Fill"
$grid.RowTemplate.Height = 38
$grid.ColumnHeadersHeight = 40
$grid.EnableHeadersVisualStyles = $false
$grid.ColumnHeadersDefaultCellStyle.BackColor = [System.Drawing.Color]::FromArgb(238, 242, 246)
$grid.ColumnHeadersDefaultCellStyle.Font = New-Object System.Drawing.Font("Microsoft YaHei UI", 9.5, [System.Drawing.FontStyle]::Bold)
$form.Controls.Add($grid)
$grid.BringToFront()

[void]$grid.Columns.Add("Browser", "影响浏览器")
[void]$grid.Columns.Add("Hive", "范围")
[void]$grid.Columns.Add("FriendlyName", "策略名称 (中文译名)")
[void]$grid.Columns.Add("KeyName", "原始键值/子项名")
[void]$grid.Columns.Add("CurrentVal", "当前值")
[void]$grid.Columns.Add("Risk", "来源/风险评估")

foreach ($hCol in @("FullPath", "RawReg", "ItemType")) {
    $col = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
    $col.Name = $hCol
    $col.Visible = $false
    [void]$grid.Columns.Add($col)
}

$btnColDefault = New-Object System.Windows.Forms.DataGridViewButtonColumn
$btnColDefault.Name = "ActionDefault"
$btnColDefault.HeaderText = "单项清理"
$btnColDefault.Text = "恢复默认"
$btnColDefault.UseColumnTextForButtonValue = $true
[void]$grid.Columns.Add($btnColDefault)

$btnColRec = New-Object System.Windows.Forms.DataGridViewButtonColumn
$btnColRec.Name = "ActionRec"
$btnColRec.HeaderText = "安全微调"
$btnColRec.Text = "设为推荐"
$btnColRec.UseColumnTextForButtonValue = $true
[void]$grid.Columns.Add($btnColRec)

$grid.Columns["Browser"].FillWeight = 80
$grid.Columns["Hive"].FillWeight = 40
$grid.Columns["FriendlyName"].FillWeight = 135
$grid.Columns["KeyName"].FillWeight = 125
$grid.Columns["CurrentVal"].FillWeight = 85
$grid.Columns["Risk"].FillWeight = 90
$grid.Columns["ActionDefault"].FillWeight = 65
$grid.Columns["ActionRec"].FillWeight = 65

# 7. 新手防忘机制：3 秒防抖动自动刷新计时器
$script:CountdownSec = 0
$autoTimer = New-Object System.Windows.Forms.Timer
$autoTimer.Interval = 1000

function Invoke-ApplyAndRestartExplorer {
    $autoTimer.Stop()
    $script:CountdownSec = 0
    $btnCancelAuto.Enabled = $false
    $btnCancelAuto.Text = "正在执行生效..."
    $btnCancelAuto.BackColor = [System.Drawing.Color]::FromArgb(245, 246, 248)

    $btnGpupdate.Enabled = $false
    $btnGpupdate.BackColor = [System.Drawing.Color]::FromArgb(0, 120, 215)
    $btnGpupdate.Text = "正在刷新组策略并重启资源管理器，桌面会闪烁一下，请稍候..."
    [System.Windows.Forms.Application]::DoEvents()

    Start-Process -FilePath "gpupdate.exe" -ArgumentList "/force" -WindowStyle Hidden -Wait
    Stop-Process -Name "explorer" -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 1
    if (-not (Get-Process -Name "explorer" -ErrorAction SilentlyContinue)) {
        Start-Process "explorer.exe"
    }

    $btnGpupdate.Text = "刷新组策略并重启资源管理器（清理后点此立即生效）"
    $btnGpupdate.BackColor = [System.Drawing.Color]::FromArgb(73, 80, 87)
    $btnGpupdate.Enabled = $true
    $btnCancelAuto.Text = "已刷新生效"
    [System.Windows.Forms.MessageBox]::Show(
        "组策略已刷新，资源管理器已重启！`n`n请完全关闭并重新打开您的浏览器，检查「由组织托管」提示是否已消失。",
        "生效闭环完成",
        "OK",
        "Information"
    )
}

function Start-AutoApplyCountdown {
    # 每次清理/微调都重置为 3 秒，方便用户连续点击多条而不被打断
    $script:CountdownSec = 3
    $btnGpupdate.BackColor = [System.Drawing.Color]::FromArgb(230, 100, 20)
    $btnGpupdate.Text = "策略已修改！$($script:CountdownSec) 秒后自动刷新组策略并重启桌面（点此立即执行）"
    $btnCancelAuto.Enabled = $true
    $btnCancelAuto.Text = "取消自动刷新"
    $btnCancelAuto.BackColor = [System.Drawing.Color]::FromArgb(255, 235, 235)
    $btnCancelAuto.ForeColor = [System.Drawing.Color]::FromArgb(180, 30, 30)
    $autoTimer.Start()
}

$autoTimer.Add_Tick({
    $script:CountdownSec--
    if ($script:CountdownSec -gt 0) {
        $btnGpupdate.Text = "策略已修改！$($script:CountdownSec) 秒后自动刷新组策略并重启桌面（点此立即执行）"
    } else {
        Invoke-ApplyAndRestartExplorer
    }
})

$btnCancelAuto.Add_Click({
    $autoTimer.Stop()
    $script:CountdownSec = 0
    $btnGpupdate.BackColor = [System.Drawing.Color]::FromArgb(230, 100, 20)
    $btnGpupdate.Text = "已暂停自动刷新：请手动点击此处刷新组策略并重启资源管理器"
    $btnCancelAuto.Enabled = $false
    $btnCancelAuto.Text = "已取消自动"
    $btnCancelAuto.BackColor = [System.Drawing.Color]::FromArgb(245, 246, 248)
    $btnCancelAuto.ForeColor = [System.Drawing.Color]::FromArgb(130, 130, 130)
})

# 8. 扫描与交互事件实现
function Add-GridRowHelper {
    param($Browser, $Hive, $KeyName, $ValDisplay, $FullPath, $RawReg, $ItemType)
    if ($PolicyDict.ContainsKey($KeyName)) {
        $fName = $PolicyDict[$KeyName].Name
        $risk = $PolicyDict[$KeyName].Risk
    } else {
        $fName = "自定义/未收录策略项"
        $risk = "未知来源/自定义"
    }
    $idx = $grid.Rows.Add($Browser, $Hive, $fName, $KeyName, $ValDisplay, $risk, $FullPath, $RawReg, $ItemType)
    if ($risk -match "高危") {
        $grid.Rows[$idx].Cells["Risk"].Style.ForeColor = [System.Drawing.Color]::Red
        $grid.Rows[$idx].Cells["Risk"].Style.Font = New-Object System.Drawing.Font("Microsoft YaHei UI", 9.5, [System.Drawing.FontStyle]::Bold)
    }
}

function Invoke-PolicyScan {
    $grid.Rows.Clear()
    $lblSummary.Text = "正在深度扫描系统环境与注册表策略，请稍候..."
    [System.Windows.Forms.Application]::DoEvents()

    $txtEnvAlert.Text = (Scan-OptimizationSoftware)

    $totalItems = 0
    foreach ($target in $TargetPaths) {
        if (Test-Path -LiteralPath $target.Path) {
            $item = Get-Item -LiteralPath $target.Path -ErrorAction SilentlyContinue
            if ($item) {
                foreach ($propName in $item.GetValueNames()) {
                    $val = $item.GetValue($propName)
                    if ($val -is [array]) { $val = $val -join "; " }
                    Add-GridRowHelper -Browser $target.Browser -Hive $target.Hive -KeyName $propName -ValDisplay "$val" -FullPath $target.Path -RawReg $target.RawReg -ItemType "Property"
                    $totalItems++
                }
            }
            Get-ChildItem -LiteralPath $target.Path -ErrorAction SilentlyContinue | ForEach-Object {
                $subKeyName = $_.PSChildName
                $subVals = @()
                foreach ($vName in $_.GetValueNames()) {
                    $subVals += "$vName=$($_.GetValue($vName))"
                }
                $valText = if ($subVals.Count -gt 0) { "[列表共$($subVals.Count)项] " + ($subVals -join "; ") } else { "[空策略子项]" }
                Add-GridRowHelper -Browser $target.Browser -Hive $target.Hive -KeyName $subKeyName -ValDisplay $valText -FullPath $_.PSPath -RawReg $target.RawReg -ItemType "SubKey"
                $totalItems++
            }
        }
    }

    if ($totalItems -eq 0) {
        $lblSummary.Text = "体检完成：未检测到激活的浏览器组策略（工作目录：$AppDir）。"
        $lblSummary.ForeColor = [System.Drawing.Color]::FromArgb(40, 167, 69)
    } else {
        $lblSummary.Text = "体检完成：共发现 $totalItems 条生效中的组策略，这会导致浏览器显示「由组织托管」。请逐条处理："
        $lblSummary.ForeColor = [System.Drawing.Color]::FromArgb(200, 40, 40)
    }
}

$btnScan.Add_Click({ Invoke-PolicyScan })

$grid.Add_CellContentClick({
    param($sender, $e)
    if ($e.RowIndex -lt 0) { return }

    $colName  = $grid.Columns[$e.ColumnIndex].Name
    $row      = $grid.Rows[$e.RowIndex]
    $regPath  = $row.Cells["FullPath"].Value
    $rawReg   = $row.Cells["RawReg"].Value
    $keyName  = $row.Cells["KeyName"].Value
    $itemType = $row.Cells["ItemType"].Value

    if ($colName -eq "ActionDefault") {
        Backup-RegistryBranch -RawRegPath $rawReg
        if ($itemType -eq "SubKey") {
            Remove-Item -LiteralPath $regPath -Recurse -Force -ErrorAction SilentlyContinue
        } else {
            Remove-ItemProperty -LiteralPath $regPath -Name $keyName -ErrorAction SilentlyContinue
        }
        Invoke-PolicyScan
        Start-AutoApplyCountdown
    }
    elseif ($colName -eq "ActionRec") {
        if ($PolicyDict.ContainsKey($keyName)) {
            $rec = $PolicyDict[$keyName]
            Backup-RegistryBranch -RawRegPath $rawReg
            if ($rec.RecType -eq "Delete") {
                if ($itemType -eq "SubKey") {
                    Remove-Item -LiteralPath $regPath -Recurse -Force -ErrorAction SilentlyContinue
                } else {
                    Remove-ItemProperty -LiteralPath $regPath -Name $keyName -ErrorAction SilentlyContinue
                }
            } elseif ($rec.RecType -match "^DWORD:(\d+)$" -and $itemType -eq "Property") {
                $targetVal = [int]$Matches[1]
                Set-ItemProperty -LiteralPath $regPath -Name $keyName -Value $targetVal -Type DWord
            }
            Invoke-PolicyScan
            Start-AutoApplyCountdown
        } else {
            [System.Windows.Forms.MessageBox]::Show("该条目为未收录的生僻策略，建议直接点击右侧【恢复默认】将其删除。", "提示", "OK", "Information")
        }
    }
})

$btnRestoreAll.Add_Click({
    if ($grid.Rows.Count -eq 0) {
        [System.Windows.Forms.MessageBox]::Show("当前列表中没有需要清理的策略项。", "提示", "OK", "Information")
        return
    }
    $res = [System.Windows.Forms.MessageBox]::Show("确定要将列表中所有 $($grid.Rows.Count) 条策略全部恢复默认（删除）吗？`n操作前会自动导出注册表备份至：$BackupDir", "确认批量恢复", "YesNo", "Question")
    if ($res -eq "Yes") {
        foreach ($row in $grid.Rows) {
            Backup-RegistryBranch -RawRegPath $row.Cells["RawReg"].Value
            if ($row.Cells["ItemType"].Value -eq "SubKey") {
                Remove-Item -LiteralPath $row.Cells["FullPath"].Value -Recurse -Force -ErrorAction SilentlyContinue
            } else {
                Remove-ItemProperty -LiteralPath $row.Cells["FullPath"].Value -Name $row.Cells["KeyName"].Value -ErrorAction SilentlyContinue
            }
        }
        Invoke-PolicyScan
        Start-AutoApplyCountdown
    }
})

$btnCallBat.Add_Click({
    $targetBat = Join-Path -Path $AppDir -ChildPath "delete_chrome_policies.bat"

    if (-not (Test-Path -LiteralPath $targetBat)) {
        [System.Windows.Forms.MessageBox]::Show(
            "未在当前目录找到 delete_chrome_policies.bat！`n`n当前程序目录：`n$AppDir`n`n请确认 delete_chrome_policies.bat 已与本程序放在同一文件夹内。",
            "未找到同目录清理脚本",
            "OK",
            "Warning"
        )
        return
    }

    $confirm = [System.Windows.Forms.MessageBox]::Show(
        "即将调用同级目录下的原版全清脚本：`n$targetBat`n`n执行完成后界面将自动重新扫描验证，是否继续？",
        "调用原版脚本确认",
        "YesNo",
        "Question"
    )
    if ($confirm -eq "Yes") {
        Start-Process -FilePath "cmd.exe" -ArgumentList "/c `"$targetBat`"" -Verb RunAs -Wait
        Invoke-PolicyScan
        Start-AutoApplyCountdown
    }
})

$btnOpenBackup.Add_Click({
    if (-not (Test-Path -LiteralPath $BackupDir)) {
        [System.Windows.Forms.MessageBox]::Show(
            "当前尚未执行过清理或修改操作，暂未生成注册表备份文件。`n`n一旦执行「恢复默认」或「设为推荐」，备份文件将自动保存到：`n$BackupDir",
            "暂无备份记录",
            "OK",
            "Information"
        )
        return
    }
    Start-Process "explorer.exe" -ArgumentList "`"$BackupDir`""
})

$btnGpupdate.Add_Click({
    Invoke-ApplyAndRestartExplorer
})

$form.Add_Shown({ Invoke-PolicyScan })
[void]$form.ShowDialog()

