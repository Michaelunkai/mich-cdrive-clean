param([string[]]$Src=@('C:\Program Files\LLVM','C:\Users\Admin\.rustup','C:\Users\Admin\gcc_reinstall','C:\Users\Admin\Documents\WindowsPowerShell\Gnet','C:\Users\Admin\Documents\WindowsPowerShell\.git','C:\Users\Admin\.claude\front-kit','C:\Users\Admin\OpenJarvis','C:\Users\Admin\Documents\WindowsPowerShell\PSLZ-backups','C:\Users\Admin\ProfileMigrationBackup','C:\Program Files\GIGABYTE','C:\Program Files (x86)\Microsoft Visual Studio','C:\Program Files (x86)\dotnet','C:\Program Files\dotnet','C:\ProgramData\Package Cache','C:\Users\Admin\AppData\Roaming\com.pais.handy\models','C:\Users\Admin\AppData\Local\Programs\Ollama\lib'))
$base='F:\backup\c-offload\relocated'
foreach($s in $Src){
  $name=($s -replace '^C:\\','' -replace '[\\: ]','_'); $dst=Join-Path $base $name
  $it=Get-Item -LiteralPath $s -Force -ea 0
  if(-not $it){ "SKIP missing $s"; continue }
  if($it.LinkType){ "SKIP already link $s"; continue }
  $before=(gci -LiteralPath $s -Recurse -Force -File -ea 0 | measure Length -Sum)
  robocopy $s $dst /MIR /COPY:DAT /DCOPY:DAT /R:1 /W:1 /XJ /NFL /NDL /NJH /NJS /NP /MT:16 | Out-Null
  $rc=$LASTEXITCODE
  $after=(gci -LiteralPath $dst -Recurse -Force -File -ea 0 | measure Length -Sum)
  if($rc -ge 8 -or $before.Count -ne $after.Count -or $before.Sum -ne $after.Sum){ "FAIL copy $s rc=$rc src=$($before.Count)/$($before.Sum) dst=$($after.Count)/$($after.Sum) (source untouched)"; continue }
  $old="$s.reloc-old"
  try { Rename-Item -LiteralPath $s -NewName ([IO.Path]::GetFileName($old)) -ErrorAction Stop } catch { "FAIL rename (locked?) $s : $($_.Exception.Message) (source untouched)"; continue }
  cmd /c mklink /J "$s" "$dst" | Out-Null
  if((Get-Item -LiteralPath $s -Force).LinkType -eq 'Junction' -and (Test-Path -LiteralPath $s)){
    Remove-Item -LiteralPath $old -Recurse -Force -ea SilentlyContinue
    if(Test-Path -LiteralPath $old){ "PARTIAL $s linked but old leftover" } else { "OK  $s -> $dst  ($([math]::Round($before.Sum/1GB,2)) GB)" }
  } else { Rename-Item -LiteralPath $old -NewName ([IO.Path]::GetFileName($s)); "ROLLBACK $s" }
}
