# Generates src\Warden.App\Assets\warden.ico (multi-size, PNG-compressed) + a 256px PNG.
# Design matches the in-app title bar: dark rounded tile, indigo->violet shield (ShieldGeometry), white check.
Add-Type -AssemblyName System.Drawing
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$out = Join-Path (Split-Path -Parent $root) 'src\Warden.App\Assets'
New-Item -ItemType Directory -Force -Path $out | Out-Null

function New-RoundRect([float]$x, [float]$y, [float]$w, [float]$h, [float]$r) {
    $p = New-Object System.Drawing.Drawing2D.GraphicsPath
    $d = $r * 2
    $p.AddArc($x, $y, $d, $d, 180, 90)
    $p.AddArc($x + $w - $d, $y, $d, $d, 270, 90)
    $p.AddArc($x + $w - $d, $y + $h - $d, $d, $d, 0, 90)
    $p.AddArc($x, $y + $h - $d, $d, $d, 90, 90)
    $p.CloseFigure()
    return $p
}

function Draw-Icon([int]$size) {
    $bmp = New-Object System.Drawing.Bitmap $size, $size, ([System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = 'AntiAlias'; $g.PixelOffsetMode = 'HighQuality'
    $g.Clear([System.Drawing.Color]::Transparent)

    # Tile (skipped at 16px so the shield stays readable in the tray/taskbar small size)
    $small = $size -le 16
    if (-not $small) {
        $m = $size * 0.03
        $tile = New-RoundRect $m $m ($size - 2 * $m) ($size - 2 * $m) ($size * 0.22)
        $tileRect = New-Object System.Drawing.RectangleF $m, $m, ($size - 2 * $m), ($size - 2 * $m)
        $tb = New-Object System.Drawing.Drawing2D.LinearGradientBrush $tileRect, ([System.Drawing.Color]::FromArgb(255, 0x1D, 0x1F, 0x2C)), ([System.Drawing.Color]::FromArgb(255, 0x0C, 0x0D, 0x13)), 90
        $g.FillPath($tb, $tile)
        $pen = New-Object System.Drawing.Pen ([System.Drawing.Color]::FromArgb(255, 0x27, 0x2A, 0x3A)), ([Math]::Max(1, $size / 64))
        $g.DrawPath($pen, $tile)
    }

    # Shield: ShieldGeometry is in a 24x24 box (x 3..21, y 1..23). Map it into the icon.
    $scale = if ($small) { $size / 23.0 } else { $size * 0.66 / 22.0 }
    $ox = ($size - 18 * $scale) / 2 - 3 * $scale
    $oy = ($size - 22 * $scale) / 2 - 1 * $scale
    function P([float]$x, [float]$y) { New-Object System.Drawing.PointF ($ox + $x * $scale), ($oy + $y * $scale) }
    $sh = New-Object System.Drawing.Drawing2D.GraphicsPath
    $sh.AddLine((P 12 1), (P 21 4.5))
    $sh.AddLine((P 21 4.5), (P 21 11.5))
    $sh.AddBezier((P 21 11.5), (P 21 16.8), (P 17.2 21.4), (P 12 23))
    $sh.AddBezier((P 12 23), (P 6.8 21.4), (P 3 16.8), (P 3 11.5))
    $sh.AddLine((P 3 11.5), (P 3 4.5))
    $sh.CloseFigure()
    $shRect = New-Object System.Drawing.RectangleF (P 3 1).X, (P 3 1).Y, (18 * $scale), (22 * $scale)
    $sb = New-Object System.Drawing.Drawing2D.LinearGradientBrush $shRect, ([System.Drawing.Color]::FromArgb(255, 0x6F, 0x7B, 0xFF)), ([System.Drawing.Color]::FromArgb(255, 0xA0, 0x8D, 0xFF)), 45
    $g.FillPath($sb, $sh)

    # Check mark (CheckGeometry scaled down into the shield)
    $cw = [Math]::Max(1.5, 2.6 * $scale)
    $cp = New-Object System.Drawing.Pen ([System.Drawing.Color]::White), $cw
    $cp.StartCap = 'Round'; $cp.EndCap = 'Round'; $cp.LineJoin = 'Round'
    $g.DrawLines($cp, [System.Drawing.PointF[]]@((P 7.8 12), (P 10.9 15.1), (P 16.4 9.2)))

    $g.Dispose()
    return $bmp
}

$sizes = 16, 20, 24, 32, 40, 48, 64, 128, 256
$pngs = @{}
foreach ($s in $sizes) {
    $b = Draw-Icon $s
    $ms = New-Object IO.MemoryStream
    $b.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
    $pngs[$s] = $ms.ToArray()
    if ($s -eq 256) { $b.Save((Join-Path $out 'warden-256.png'), [System.Drawing.Imaging.ImageFormat]::Png) }
    $b.Dispose()
}
# ICO container: header + directory + PNG payloads
$ico = New-Object IO.MemoryStream
$w = New-Object IO.BinaryWriter $ico
$w.Write([UInt16]0); $w.Write([UInt16]1); $w.Write([UInt16]$sizes.Count)
$offset = 6 + 16 * $sizes.Count
foreach ($s in $sizes) {
    $data = $pngs[$s]
    $dim = if ($s -ge 256) { 0 } else { $s }
    $w.Write([byte]$dim); $w.Write([byte]$dim)
    $w.Write([byte]0); $w.Write([byte]0); $w.Write([UInt16]1); $w.Write([UInt16]32)
    $w.Write([UInt32]$data.Length); $w.Write([UInt32]$offset)
    $offset += $data.Length
}
foreach ($s in $sizes) { $w.Write($pngs[$s]) }
$icoPath = Join-Path $out 'warden.ico'
[IO.File]::WriteAllBytes($icoPath, $ico.ToArray())
"icon: $((Get-Item $icoPath).Length) bytes, $($sizes.Count) sizes -> $icoPath"
