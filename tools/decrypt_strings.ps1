$raw  = [IO.File]::ReadAllBytes('C:\Analysis\payload.bin')
$base = 0x19E97; $blob = $raw[$base..($base+19546-1)]
function Dec([int]$id) {
  if ($id -lt 0) { return '' }
  $off = $id -bxor [BitConverter]::ToInt32($blob,0)
  $len = [BitConverter]::ToInt32($blob,$off); $key = [BitConverter]::ToInt32($blob,$off+4)
  $a = [byte[]]$blob[($off+8)..($off+8+$len-1)]
  $i=0; $j=$len-1
  while ($i -lt $j) { $a[$i] = $a[$i] -bxor $a[$j]; $a[$j] = $a[$j] -bxor (($a[$i] -bxor $key) -band 0xFF); $a[$i] = $a[$i] -bxor $a[$j]; $i++; $j-- }
  if ($len % 2 -ne 0) { $a[$len -shr 1] = $a[$len -shr 1] -bxor ($key -band 0xFF) }
  [Text.Encoding]::UTF8.GetString($a)
}
"== config A.b =="
Get-Content C:\Analysis\src\*\A\b.2.cs | ? { $_ -match 'public static (\S+) (\w+) = (.*);' } | % {
  $t=$Matches[1]; $n=$Matches[2]; $v=$Matches[3]
  if ($v -match 'u\.A\((-?\d+)\)') { $s = Dec ([int]$Matches[1]); if ($n -ceq 'n') { $s = '<MASQUE ' + $s.Length + ' car.>' } ; "$t $n = '$s'" } else { "$t $n = $v" }
}
"== all strings (count) =="
$ids = Select-String -Path (Get-ChildItem -Recurse C:\Analysis\src -Filter *.cs).FullName -Pattern 'u\.A\((-?\d+)\)' -AllMatches | % { $_.Matches } | % { [int]$_.Groups[1].Value } | Sort -Unique
$out = foreach ($id in $ids) { try { "$id`t" + (Dec $id) } catch { "$id`tERR" } }
$out | Set-Content -Encoding UTF8 C:\Analysis\strings_all.txt
$ids.Count
