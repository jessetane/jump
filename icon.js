import zlib from 'node:zlib'
import { APP_NAME, escapeHtml } from './util.js'

export {
	renderHeadMeta,
	renderIconPng,
	renderIconSvg,
	renderIco
}

const SPEC = {
	fg: [0x00, 0x00, 0x00],
	pts: [
		[0.65, 0.25],
		[0.65, 0.62],
		[0.50, 0.77],
		[0.41, 0.77],
		[0.34, 0.70]
	],
	vias: [
		[0.65, 0.25],
		[0.34, 0.70]
	],
	strokeR: 0.048,
	nodeOuter: 0.078,
	nodeInner: 0.034
}

const CRC_TABLE = new Uint32Array(256)
for (let i = 0; i < 256; i++) {
	let c = i
	for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1)
	CRC_TABLE[i] = c >>> 0
}

function hex (rgb) {
	return `#${rgb.map(n => n.toString(16).padStart(2, '0')).join('')}`
}

function crc32 (buf) {
	let c = 0xffffffff
	for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8)
	return (c ^ 0xffffffff) >>> 0
}

function pngChunk (type, data) {
	const len = Buffer.allocUnsafe(4)
	len.writeUInt32BE(data.length, 0)
	const typeBuf = Buffer.from(type, 'ascii')
	const crcBuf = Buffer.allocUnsafe(4)
	crcBuf.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])), 0)
	return Buffer.concat([len, typeBuf, data, crcBuf])
}

function encodePng (width, height, rgba) {
	const stride = width * 4 + 1
	const raw = Buffer.allocUnsafe(stride * height)
	for (let y = 0; y < height; y++) {
		raw[y * stride] = 0
		rgba.copy(raw, y * stride + 1, y * width * 4, (y + 1) * width * 4)
	}
	const ihdr = Buffer.allocUnsafe(13)
	ihdr.writeUInt32BE(width, 0)
	ihdr.writeUInt32BE(height, 4)
	ihdr[8] = 8
	ihdr[9] = 6
	ihdr[10] = 0
	ihdr[11] = 0
	ihdr[12] = 0
	return Buffer.concat([
		Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]),
		pngChunk('IHDR', ihdr),
		pngChunk('IDAT', zlib.deflateSync(raw, { level: 9 })),
		pngChunk('IEND', Buffer.alloc(0))
	])
}

function distSegment (px, py, ax, ay, bx, by) {
	const vx = bx - ax
	const vy = by - ay
	const wx = px - ax
	const wy = py - ay
	const t = Math.max(0, Math.min(1, (wx * vx + wy * vy) / (vx * vx + vy * vy)))
	return Math.hypot(px - (ax + t * vx), py - (ay + t * vy))
}

function cov (d, aa) {
	return Math.max(0, Math.min(1, 0.5 - d / aa))
}

/** Rasterizes the jump icon to an anti-aliased RGBA PNG buffer. */
function renderIconPng (size, { bg = null, halo = 0 } = {}) {
	const buf = Buffer.alloc(size * size * 4)
	const aa = 1.0 / size
	const { fg, pts, vias, strokeR, nodeOuter, nodeInner } = SPEC
	for (let py = 0; py < size; py++) {
		const y = (py + 0.5) / size
		for (let px = 0; px < size; px++) {
			const x = (px + 0.5) / size
			const idx = (py * size + px) * 4
			let dShape = Infinity
			for (let i = 0; i < pts.length - 1; i++) {
				dShape = Math.min(dShape, distSegment(x, y, pts[i][0], pts[i][1], pts[i + 1][0], pts[i + 1][1]) - strokeR)
			}
			for (const [vx, vy] of vias) {
				dShape = Math.min(dShape, Math.hypot(x - vx, y - vy) - nodeOuter)
			}
			let d = dShape
			if (size >= 32) {
				let dHole = Infinity
				for (const [vx, vy] of vias) {
					dHole = Math.min(dHole, Math.hypot(x - vx, y - vy) - nodeInner)
				}
				d = Math.max(dShape, -dHole)
			}
			const fgCov = cov(d, aa)
			if (bg) {
				buf[idx] = Math.round(fg[0] * fgCov + bg[0] * (1 - fgCov))
				buf[idx + 1] = Math.round(fg[1] * fgCov + bg[1] * (1 - fgCov))
				buf[idx + 2] = Math.round(fg[2] * fgCov + bg[2] * (1 - fgCov))
				buf[idx + 3] = 0xff
			} else if (halo > 0) {
				const outerCov = cov(dShape - halo, aa)
				if (outerCov <= 0) continue
				const whiteMix = Math.max(0, 1 - fgCov / outerCov)
				const c = Math.round(whiteMix * 255)
				buf[idx] = c
				buf[idx + 1] = c
				buf[idx + 2] = c
				buf[idx + 3] = Math.round(outerCov * 255)
			} else {
				buf[idx] = fg[0]
				buf[idx + 1] = fg[1]
				buf[idx + 2] = fg[2]
				buf[idx + 3] = Math.round(fgCov * 255)
			}
		}
	}
	return encodePng(size, size, buf)
}

/** Wraps one or more PNG icon buffers into an ICO container. */
function renderIco (images) {
	const count = images.length
	const header = Buffer.alloc(6 + count * 16)
	header.writeUInt16LE(1, 2)
	header.writeUInt16LE(count, 4)
	let offset = header.length
	for (let i = 0; i < count; i++) {
		const { size, png } = images[i]
		const entry = 6 + i * 16
		header[entry] = size >= 256 ? 0 : size
		header[entry + 1] = size >= 256 ? 0 : size
		header.writeUInt16LE(1, entry + 4)
		header.writeUInt16LE(32, entry + 6)
		header.writeUInt32LE(png.length, entry + 8)
		header.writeUInt32LE(offset, entry + 12)
		offset += png.length
	}
	return Buffer.concat([header, ...images.map(img => img.png)])
}

/** Emits the vector SVG favicon from the same canonical geometry. */
function renderIconSvg () {
	const s = 100
	const strokeW = +(SPEC.strokeR * 2 * s).toFixed(2)
	const padR = +(SPEC.nodeOuter * s).toFixed(2)
	const holeR = +(SPEC.nodeInner * s).toFixed(2)
	const d = SPEC.pts.map(([x, y], i) => `${i === 0 ? 'M' : 'L'} ${+(x * s).toFixed(2)} ${+(y * s).toFixed(2)}`).join(' ')
	const pads = SPEC.vias.map(([x, y]) => `<circle class="p" cx="${+(x * s).toFixed(2)}" cy="${+(y * s).toFixed(2)}" r="${padR}"/>`).join('')
	const holes = SPEC.vias.map(([x, y]) => `<circle cx="${+(x * s).toFixed(2)}" cy="${+(y * s).toFixed(2)}" r="${holeR}" fill="#000"/>`).join('')
	const fg = hex(SPEC.fg)
	return Buffer.from([
		`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${s} ${s}">`,
		`<style>.t{fill:none;stroke:${fg}}.p{fill:${fg}}@media(prefers-color-scheme:dark){.t{stroke:#fff}.p{fill:#fff}}</style>`,
		`<mask id="v"><rect width="${s}" height="${s}" fill="#fff"/>${holes}</mask>`,
		`<g mask="url(#v)"><path class="t" d="${d}" stroke-width="${strokeW}" stroke-linecap="round" stroke-linejoin="round"/>${pads}</g>`,
		`</svg>`
	].join(''))
}

/** Renders link preview metadata and favicon tags for an HTML head. */
function renderHeadMeta ({ baseUrl, title, description }) {
	const safeTitle = escapeHtml(title)
	const safeDesc = escapeHtml(description)
	const imageUrl = escapeHtml(`${baseUrl}/icon.png`)
	return [
		`<meta name="theme-color" content="#ffffff">`,
		`<meta name="description" content="${safeDesc}">`,
		`<meta property="og:type" content="website">`,
		`<meta property="og:title" content="${safeTitle}">`,
		`<meta property="og:description" content="${safeDesc}">`,
		`<meta property="og:image" content="${imageUrl}">`,
		`<meta property="og:image:width" content="512">`,
		`<meta property="og:image:height" content="512">`,
		`<meta property="og:image:alt" content="${escapeHtml(APP_NAME)}">`,
		`<meta name="twitter:card" content="summary">`,
		`<meta name="twitter:title" content="${safeTitle}">`,
		`<meta name="twitter:description" content="${safeDesc}">`,
		`<meta name="twitter:image" content="${imageUrl}">`,
		`<link rel="icon" type="image/svg+xml" href="/favicon.svg">`,
		`<link rel="icon" type="image/png" sizes="32x32" href="/favicon.png">`,
		`<link rel="apple-touch-icon" sizes="180x180" href="/apple-touch-icon.png">`
	].join('\n\t\t')
}
