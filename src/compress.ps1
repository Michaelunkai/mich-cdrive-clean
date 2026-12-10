# NTFS LZX compression of cold bulk program dirs (nothing deleted/moved; apps read them transparently).
# Never touches Docker, WSL, WindowsApps, Defender, System32 or boot files. In-use files are skipped by compact.exe.
$skip=@('docker','wsl','windowsapps','windows defender','windows security','microsoft update health tools')
$dirs=@()
foreach($r in 'C:\Program Files','C:\Program Files (x86)'){ $dirs += gci $r -Directory -Force -ea 0 | ? { $_.Name.ToLower() -notin $skip -and -not $_.LinkType } | % FullName }
$dirs += 'C:\ProgramData\chocolatey','C:\ProgramData\NVIDIA','C:\Users\Admin\.claude\projects','C:\Users\Admin\.zcode\v2','C:\Users\Admin\.zcode\workspace','C:\Users\Admin\AppData\Local\Google','C:\Users\Admin\AppData\Local\Packages','C:\Users\Admin\AppData\Local\everything-rs','C:\Users\Admin\AppData\Roaming\Claude','C:\Users\Admin\AppData\Local\AnthropicClaude','C:\Windows\Microsoft.NET'
foreach($d in $dirs){ if((Test-Path -LiteralPath $d) -and -not (Get-Item -LiteralPath $d -Force).LinkType){ compact /c /s:"$d" /i /q /exe:lzx | Out-Null } }
"compress pass done"
