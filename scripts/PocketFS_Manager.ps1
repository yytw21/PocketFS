$ErrorActionPreference = "SilentlyContinue"
$Host.UI.RawUI.WindowTitle = "PocketFS 虚拟盘与文件管理"
$exe = "C:\Program Files\PocketFS\pocketfs-host.exe"
$apk = "C:\Program Files\PocketFS\pocketfs-agent.apk"
$workDir = "C:\Program Files\PocketFS"

function Show-Menu {
    Clear-Host
    $procs = Get-Process -Name "pocketfs-host" -ErrorAction SilentlyContinue
    $mounted = Test-Path "Z:\"
    Write-Host "=================================================" -ForegroundColor Cyan
    Write-Host "          PocketFS 虚拟盘与分类文件管理" -ForegroundColor Cyan
    Write-Host "=================================================" -ForegroundColor Cyan
    Write-Host ""
    if ($procs -or $mounted) {
        Write-Host " 当前状态: [已挂载] Z: 盘运行中" -ForegroundColor Green
    } else {
        Write-Host " 当前状态: [未挂载] Z: 盘未运行" -ForegroundColor Yellow
    }
    Write-Host ""
    Write-Host "  [1] 启动深色分类浏览界面 (GUI + 自动挂载 Z:)"
    Write-Host "  [2] 挂载 Z: 盘 (优先免ADB局域网直连，失败回退ADB)"
    Write-Host "  [3] 挂载 Z: 盘 (ADB 模式，支持穿透 QQ 目录)"
    Write-Host "  [4] 打开 Z: 盘 (资源管理器)"
    Write-Host "  [5] 关掉并卸载 Z: 盘"
    Write-Host "  [0] 退出本管理窗口"
    Write-Host ""
}

while ($true) {
    Show-Menu
    $choice = Read-Host "请选择操作 (0-5)"
    switch ($choice) {
        "1" {
            Start-Process -FilePath $exe -ArgumentList "gui --drive Z: --direct --apk `"$apk`"" -WorkingDirectory $workDir
            Write-Host "正在启动深色分类浏览界面并挂载 Z: 盘..." -ForegroundColor Green
            Start-Sleep -Seconds 2
        }
        "2" {
            $existing = Get-Process -Name "pocketfs-host" -ErrorAction SilentlyContinue
            if ($existing) {
                Write-Host "PocketFS 已在运行中。" -ForegroundColor Yellow
            } else {
                Start-Process -FilePath $exe -ArgumentList "mount --drive Z: --direct --apk `"$apk`"" -WorkingDirectory $workDir
                Write-Host "已启动 PocketFS 免ADB直连挂载 Z: 盘..." -ForegroundColor Green
            }
            Start-Sleep -Seconds 2
        }
        "3" {
            $existing = Get-Process -Name "pocketfs-host" -ErrorAction SilentlyContinue
            if ($existing) {
                Write-Host "PocketFS 已在运行中。" -ForegroundColor Yellow
            } else {
                Start-Process -FilePath $exe -ArgumentList "mount --drive Z: --apk `"$apk`"" -WorkingDirectory $workDir
                Write-Host "已启动 PocketFS ADB 模式挂载 Z: 盘..." -ForegroundColor Green
            }
            Start-Sleep -Seconds 2
        }
        "4" {
            if (Test-Path "Z:\") {
                Start-Process explorer.exe "Z:\"
            } else {
                Write-Host "Z: 盘当前未挂载，请先按 1/2/3 挂载。" -ForegroundColor Red
                Start-Sleep -Seconds 2
            }
        }
        "5" {
            $procs = Get-Process -Name "pocketfs-host" -ErrorAction SilentlyContinue
            if ($procs) {
                $procs | Stop-Process -Force
                Start-Sleep -Seconds 1
                Write-Host "已关闭 PocketFS 并卸载 Z: 盘。" -ForegroundColor Green
            } else {
                Write-Host "未检测到运行中的 pocketfs-host 进程。" -ForegroundColor Yellow
            }
            Start-Sleep -Seconds 2
        }
        "0" {
            exit 0
        }
        default {
            Write-Host "无效选择，请重新输入。" -ForegroundColor Red
            Start-Sleep -Seconds 1
        }
    }
}
