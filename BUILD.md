# 从源码运行和验证

使用 Windows 64 位和带 Tk 的 Python。发行包的构建环境使用 Python 3.13.9 和 PyInstaller 6.22.3。应用运行时只需要 Python 标准库和 Tcl/Tk。

## 本地运行

在仓库根目录打开 PowerShell。进入 `v3.0` 可运行新版，换成 `v2.0` 可运行旧版。以下示例使用独立配置目录并跳过启动时的网络检测。

```powershell
Set-Location -LiteralPath .\v3.0
python -B source\app.py --no-auto-fetch --data-dir .\local-test-profile
```

3.0 加上 `--public` 可直接进入公开代理页面。去掉 `--no-auto-fetch` 会按设置在启动时检测。使用 `--smoke-test` 会打开界面并自动退出，建议同时指定临时数据目录。

## 本机测试

在对应版本目录内运行下面两条命令。测试需要允许本机回环连接和 Tk 窗口。

```powershell
.\tests\make_fixture.ps1
python -B -m unittest discover -s tests -v
```

脚本根据本机 PowerShell 执行策略运行。它会生成临时的 example.test 证书和测试密钥，写入 `tests/tls-fixture.json`，不会安装到系统证书库。两天后证书过期，重新运行即可。不要发布该文件。

## 构建 Windows 文件夹版

仍在对应版本目录内，在独立的 Python 环境中运行。脚本会从目录名推导版本号。

```powershell
python -m pip install PyInstaller==6.22.3
$version = (Get-Item -LiteralPath .).Name.TrimStart('v')
python -m PyInstaller --onedir --windowed --name "ProxyPilot-$version" --icon source\proxypilot.ico --add-data "source\proxypilot.ico;." source\app.py
```

对外发行时保留整个 `dist\ProxyPilot-版本号` 目录、恢复脚本、使用说明、MIT 许可证和第三方许可说明。源码包中不应包含运行时数据目录、测试证书、密钥或真实用户的实测表。

## 校验下载内容

在存放 ZIP 和 SHA256SUMS.txt 的目录里运行以下命令，将输出与同一版本的校验文件对照。

```powershell
Get-FileHash -Algorithm SHA256 -LiteralPath .\ProxyPilot-3.0-Windows-x64.zip
```

校验 2.0 时将文件名中的 `3.0` 换为 `2.0`。
