package main

import (
	"bytes"
	"image"
	"image/color"
	"image/draw"
	"image/png"

	"github.com/boombuler/barcode"
	"github.com/boombuler/barcode/qr"
)

// The URI contains the enrollment secret. Keep it in memory and fall back
// to manual entry without logging the encoder input or error.
func enrollmentQRPNG(uri string) []byte {
	code, err := qr.Encode(uri, qr.M, qr.Unicode)
	if err != nil {
		return nil
	}
	const scale = 6
	const margin = 4 * scale // four quiet modules on each side
	size := code.Bounds().Dx() * scale
	scaled, err := barcode.Scale(code, size, size)
	if err != nil {
		return nil
	}
	canvas := image.NewGray(image.Rect(0, 0, size+2*margin, size+2*margin))
	draw.Draw(canvas, canvas.Bounds(), image.NewUniform(color.White), image.Point{}, draw.Src)
	draw.Draw(canvas, canvas.Bounds().Inset(margin), scaled, image.Point{}, draw.Src)
	var buf bytes.Buffer
	if err := png.Encode(&buf, canvas); err != nil {
		return nil
	}
	return buf.Bytes()
}
