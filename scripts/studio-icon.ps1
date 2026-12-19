# Rasterize the same two polygons used by the Studio wordmark.
Add-Type -AssemblyName System.Drawing
$sizes = 16,20,24,32,40,48,64,96,128,256
$images = [System.Collections.Generic.List[byte[]]]::new()
$ink = [System.Drawing.SolidBrush]::new([System.Drawing.Color]::FromArgb(255,173,89))
$top = [System.Drawing.PointF[]]@([System.Drawing.PointF]::new(1,4),[System.Drawing.PointF]::new(31,4),[System.Drawing.PointF]::new(27,10),[System.Drawing.PointF]::new(14,10),[System.Drawing.PointF]::new(10,16),[System.Drawing.PointF]::new(3,16),[System.Drawing.PointF]::new(7,10),[System.Drawing.PointF]::new(1,10))
$leg = [System.Drawing.PointF[]]@([System.Drawing.PointF]::new(17,13),[System.Drawing.PointF]::new(25,13),[System.Drawing.PointF]::new(15,29),[System.Drawing.PointF]::new(7,29))
foreach ($size in $sizes) {
    $bmp = [System.Drawing.Bitmap]::new($size,$size)
    $canvas = [System.Drawing.Graphics]::FromImage($bmp)
    $stream = [System.IO.MemoryStream]::new()
    try {
        $canvas.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
        $canvas.ScaleTransform($size/32,$size/32)
        $canvas.FillPolygon($ink,$top)
        $canvas.FillPolygon($ink,$leg)
        $bmp.Save($stream,[System.Drawing.Imaging.ImageFormat]::Png)
        $images.Add($stream.ToArray())
    } finally { $canvas.Dispose(); $bmp.Dispose(); $stream.Dispose() }
}
$ink.Dispose()
$target = Join-Path $PSScriptRoot '..\build\studio.ico'
$writer = [System.IO.BinaryWriter]::new([System.IO.File]::Create($target))
try {
    $writer.Write([uint16]0)
    $writer.Write([uint16]1)
    $writer.Write([uint16]$sizes.Length)
    $offset = 6 + 16 * $sizes.Length
    for ($i=0; $i -lt $sizes.Length; $i++) {
        $dimension = [byte]($sizes[$i] % 256)
        $writer.Write([byte[]]@($dimension,$dimension,0,0))
        $writer.Write([uint16]1)
        $writer.Write([uint16]32)
        $writer.Write([uint32]$images[$i].Length)
        $writer.Write([uint32]$offset)
        $offset += $images[$i].Length
    }
    foreach ($bytes in $images) { $writer.Write([byte[]]$bytes) }
} finally { $writer.Dispose() }
