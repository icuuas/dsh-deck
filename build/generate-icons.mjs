/**
 * 纯 Node.js 多尺寸真二进制 ICO 图标生成脚本
 * 生成主应用图标 build/icon.ico 与系统托盘图标 build/tray.ico
 * 帧规格：16x16、32x32、48x48 采用标准 32-bit BGRA DIB + AND 掩码；256x256 采用标准 RGBA PNG。
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import zlib from 'node:zlib';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ICON_SIZES = [16, 32, 48, 256];

// ==================== 基础向量与带符号距离场工具 ====================

function clamp(v, min, max) {
  return v < min ? min : v > max ? max : v;
}

function mix(a, b, t) {
  return a + (b - a) * t;
}

function smoothstep(edge0, edge1, x) {
  const t = clamp((x - edge0) / (edge1 - edge0), 0, 1);
  return t * t * (3 - 2 * t);
}

/** 圆角矩形 SDF（中心在原点，半宽高 bx/by，圆角半径 r） */
function sdRoundedBox(px, py, bx, by, r) {
  const qx = Math.abs(px) - bx + r;
  const qy = Math.abs(py) - by + r;
  const outDist = Math.hypot(Math.max(qx, 0), Math.max(qy, 0));
  const inDist = Math.min(Math.max(qx, qy), 0);
  return outDist + inDist - r;
}

/** 旋转 45 度的圆角菱形 SDF */
function sdDiamondBox(px, py, halfSize, cornerRadius) {
  const invSqrt2 = Math.SQRT1_2;
  const rx = (px - py) * invSqrt2;
  const ry = (px + py) * invSqrt2;
  return sdRoundedBox(rx, ry, halfSize, halfSize, cornerRadius);
}

/** 圆形 SDF */
function sdCircle(px, py, r) {
  return Math.hypot(px, py) - r;
}

/** 线段胶囊 SDF */
function sdSegment(px, py, ax, ay, bx, by) {
  const pax = px - ax;
  const pay = py - ay;
  const bax = bx - ax;
  const bay = by - ay;
  const denom = bax * bax + bay * bay;
  const h = denom > 0 ? clamp((pax * bax + pay * bay) / denom, 0, 1) : 0;
  return Math.hypot(pax - bax * h, pay - bay * h);
}

/** 标准预乘 Alpha 图层叠加（src over dst，均采用 0..1 浮点 RGBA） */
function blendOver(dst, srcR, srcG, srcB, srcA) {
  const a = clamp(srcA, 0, 1);
  if (a <= 0) return;
  const outA = a + dst[3] * (1 - a);
  if (outA <= 1e-6) {
    dst[0] = 0;
    dst[1] = 0;
    dst[2] = 0;
    dst[3] = 0;
    return;
  }
  dst[0] = (srcR * a + dst[0] * dst[3] * (1 - a)) / outA;
  dst[1] = (srcG * a + dst[1] * dst[3] * (1 - a)) / outA;
  dst[2] = (srcB * a + dst[2] * dst[3] * (1 - a)) / outA;
  dst[3] = outA;
}

// ==================== 主图标与托盘图标矢量采样器 ====================

/**
 * 采样主应用图标像素（归一化坐标 [-1, 1]）
 * 视觉构图：深海藏蓝圆角底板 + 青色细高光描边 + 双层甲板菱形 + 核心节点高光圆点
 */
function sampleAppIcon(nx, ny, pixelScale) {
  const aa = Math.max(0.015, pixelScale * 1.15);
  const rgba = [0, 0, 0, 0];

  // 1. 深海藏蓝圆角矩形底座
  const baseDist = sdRoundedBox(nx, ny, 0.88, 0.88, 0.24);
  const baseMask = 1 - smoothstep(-aa, aa, baseDist);
  if (baseMask > 0) {
    const gradT = clamp((nx + ny + 1.76) / 3.52, 0, 1);
    const bgR = mix(11 / 255, 21 / 255, gradT);
    const bgG = mix(22 / 255, 48 / 255, gradT);
    const bgB = mix(42 / 255, 84 / 255, gradT);
    blendOver(rgba, bgR, bgG, bgB, baseMask);
  }

  // 2. 内嵌微光边框
  const borderDist = Math.abs(sdRoundedBox(nx, ny, 0.82, 0.82, 0.20)) - 0.024;
  const borderMask = (1 - smoothstep(-aa, aa, borderDist)) * baseMask;
  if (borderMask > 0) {
    blendOver(rgba, 34 / 255, 211 / 255, 238 / 255, borderMask * 0.65);
  }

  // 3. 后层甲板菱形（偏左下深湖蓝）
  const backDist = sdDiamondBox(nx + 0.09, ny + 0.08, 0.42, 0.08);
  const backMask = 1 - smoothstep(-aa, aa, backDist);
  if (backMask > 0) {
    blendOver(rgba, 2 / 255, 132 / 255, 199 / 255, backMask * 0.78);
  }

  // 4. 前层甲板菱形（偏右上亮青渐变）
  const frontDist = sdDiamondBox(nx - 0.06, ny - 0.06, 0.42, 0.08);
  const frontMask = 1 - smoothstep(-aa, aa, frontDist);
  if (frontMask > 0) {
    const deckT = clamp((nx - ny + 1.0) * 0.5, 0, 1);
    const fR = mix(45 / 255, 56 / 255, deckT);
    const fG = mix(212 / 255, 189 / 255, deckT);
    const fB = mix(191 / 255, 248 / 255, deckT);
    blendOver(rgba, fR, fG, fB, frontMask * 0.96);
  }

  // 5. 甲板内部深色镂空通道线与中央连通节点
  const slotDist = sdSegment(nx, ny, -0.22, 0.22, 0.26, -0.26) - 0.055;
  const slotMask = 1 - smoothstep(-aa, aa, slotDist);
  if (slotMask > 0) {
    blendOver(rgba, 11 / 255, 24 / 255, 44 / 255, slotMask * 0.92);
  }

  const nodeDist = sdCircle(nx - 0.04, ny - 0.04, 0.125);
  const nodeMask = 1 - smoothstep(-aa, aa, nodeDist);
  if (nodeMask > 0) {
    blendOver(rgba, 240 / 255, 253 / 255, 250 / 255, nodeMask);
  }

  return rgba;
}

/**
 * 采样系统托盘图标像素（专为 16x16 高对比度与清晰轮廓优化）
 */
function sampleTrayIcon(nx, ny, pixelScale) {
  const aa = Math.max(0.02, pixelScale * 1.1);
  const rgba = [0, 0, 0, 0];

  // 1. 饱满深藏蓝外菱形底（适配深浅任务栏）
  const outerDist = sdDiamondBox(nx, ny, 0.64, 0.12);
  const outerMask = 1 - smoothstep(-aa, aa, outerDist);
  if (outerMask > 0) {
    blendOver(rgba, 15 / 255, 23 / 255, 42 / 255, outerMask);
  }

  // 2. 高对比亮青色内甲板环
  const ringDist = Math.abs(sdDiamondBox(nx, ny, 0.44, 0.08)) - 0.095;
  const ringMask = 1 - smoothstep(-aa, aa, ringDist);
  if (ringMask > 0) {
    const t = clamp((ny + 0.8) / 1.6, 0, 1);
    blendOver(
      rgba,
      mix(56 / 255, 45 / 255, t),
      mix(189 / 255, 212 / 255, t),
      mix(248 / 255, 191 / 255, t),
      ringMask,
    );
  }

  // 3. 中心纯白高亮节点圆点
  const coreDist = sdCircle(nx, ny, 0.18);
  const coreMask = 1 - smoothstep(-aa, aa, coreDist);
  if (coreMask > 0) {
    blendOver(rgba, 240 / 255, 253 / 255, 250 / 255, coreMask);
  }

  return rgba;
}

/** 使用超采样抗锯齿（SSAA）光栅化指定尺寸 RGBA 像素缓冲区 */
function rasterizeRgba(size, sampler) {
  const ssaa = size <= 48 ? 4 : 2;
  const buffer = Buffer.alloc(size * size * 4);
  const pixelScale = 2 / size;

  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      let accR = 0;
      let accG = 0;
      let accB = 0;
      let accA = 0;

      for (let sy = 0; sy < ssaa; sy++) {
        for (let sx = 0; sx < ssaa; sx++) {
          const px = x + (sx + 0.5) / ssaa;
          const py = y + (sy + 0.5) / ssaa;
          const nx = (px / size) * 2 - 1;
          const ny = (py / size) * 2 - 1;
          const [r, g, b, a] = sampler(nx, ny, pixelScale);
          accR += r * a;
          accG += g * a;
          accB += b * a;
          accA += a;
        }
      }

      const samples = ssaa * ssaa;
      const outA = accA / samples;
      let outR = 0;
      let outG = 0;
      let outB = 0;
      if (outA > 1e-6) {
        outR = accR / accA;
        outG = accG / accA;
        outB = accB / accA;
      }

      const idx = (y * size + x) * 4;
      buffer[idx] = Math.round(clamp(outR, 0, 1) * 255);
      buffer[idx + 1] = Math.round(clamp(outG, 0, 1) * 255);
      buffer[idx + 2] = Math.round(clamp(outB, 0, 1) * 255);
      buffer[idx + 3] = Math.round(clamp(outA, 0, 1) * 255);
    }
  }

  return buffer;
}

// ==================== 二进制 DIB 与 PNG 编码器 ====================

/** 编码 32-bit BI_RGB DIB 帧（BITMAPINFOHEADER + 自底向上 BGRA + 1-bit AND 掩码） */
function encodeDibFrame(size, rgba) {
  const headerSize = 40;
  const xorSize = size * size * 4;
  const andRowBytes = Math.ceil(size / 32) * 4;
  const andSize = andRowBytes * size;
  const frame = Buffer.alloc(headerSize + xorSize + andSize);

  frame.writeUInt32LE(headerSize, 0);
  frame.writeInt32LE(size, 4);
  frame.writeInt32LE(size * 2, 8); // ICO 规范：XOR + AND 总高度
  frame.writeUInt16LE(1, 12); // biPlanes
  frame.writeUInt16LE(32, 14); // biBitCount
  frame.writeUInt32LE(0, 16); // BI_RGB
  frame.writeUInt32LE(xorSize + andSize, 20);

  // 写入自底向上 BGRA 像素
  let xorOffset = headerSize;
  for (let y = size - 1; y >= 0; y--) {
    for (let x = 0; x < size; x++) {
      const srcIdx = (y * size + x) * 4;
      frame[xorOffset++] = rgba[srcIdx + 2]; // B
      frame[xorOffset++] = rgba[srcIdx + 1]; // G
      frame[xorOffset++] = rgba[srcIdx]; // R
      frame[xorOffset++] = rgba[srcIdx + 3]; // A
    }
  }

  // 写入自底向上 1-bit AND 掩码
  const andBase = headerSize + xorSize;
  for (let row = 0; row < size; row++) {
    const y = size - 1 - row;
    const rowStart = andBase + row * andRowBytes;
    for (let x = 0; x < size; x++) {
      const alpha = rgba[(y * size + x) * 4 + 3];
      if (alpha < 128) {
        const byteIdx = rowStart + (x >> 3);
        const bitMask = 0x80 >> (x & 7);
        frame[byteIdx] |= bitMask;
      }
    }
  }

  return frame;
}

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[n] = c >>> 0;
  }
  return table;
})();

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function makePngChunk(type, data) {
  const typeBuf = Buffer.from(type, 'ascii');
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(data.length, 0);
  const crcInput = Buffer.concat([typeBuf, data]);
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(crcInput), 0);
  return Buffer.concat([lenBuf, typeBuf, data, crcBuf]);
}

/** 编码标准 32-bit RGBA PNG 帧（用于 256x256 高清图标） */
function encodePngFrame(size, rgba) {
  const signature = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8; // bitDepth
  ihdr[9] = 6; // colorType: RGBA
  ihdr[10] = 0; // compression
  ihdr[11] = 0; // filter
  ihdr[12] = 0; // interlace

  const stride = size * 4 + 1;
  const raw = Buffer.alloc(stride * size);
  for (let y = 0; y < size; y++) {
    const rowOut = y * stride;
    raw[rowOut] = 0; // Filter None
    rgba.copy(raw, rowOut + 1, y * size * 4, (y + 1) * size * 4);
  }

  const compressed = zlib.deflateSync(raw, { level: 9 });
  return Buffer.concat([
    signature,
    makePngChunk('IHDR', ihdr),
    makePngChunk('IDAT', compressed),
    makePngChunk('IEND', Buffer.alloc(0)),
  ]);
}

/** 将多尺寸图像帧封装为标准 Windows ICO 文件 */
function buildIcoFile(sampler) {
  const frames = ICON_SIZES.map((size) => {
    const rgba = rasterizeRgba(size, sampler);
    const payload = size === 256 ? encodePngFrame(size, rgba) : encodeDibFrame(size, rgba);
    return { size, payload };
  });

  const dirHeaderSize = 6;
  const entrySize = 16;
  let offset = dirHeaderSize + frames.length * entrySize;

  const header = Buffer.alloc(offset);
  header.writeUInt16LE(0, 0); // idReserved
  header.writeUInt16LE(1, 2); // idType (1 = ICO)
  header.writeUInt16LE(frames.length, 4); // idCount

  frames.forEach((frame, index) => {
    const entryOffset = dirHeaderSize + index * entrySize;
    header[entryOffset] = frame.size === 256 ? 0 : frame.size;
    header[entryOffset + 1] = frame.size === 256 ? 0 : frame.size;
    header[entryOffset + 2] = 0; // bColorCount
    header[entryOffset + 3] = 0; // bReserved
    header.writeUInt16LE(1, entryOffset + 4); // wPlanes
    header.writeUInt16LE(32, entryOffset + 6); // wBitCount
    header.writeUInt32LE(frame.payload.length, entryOffset + 8); // dwBytesInRes
    header.writeUInt32LE(offset, entryOffset + 12); // dwImageOffset
    offset += frame.payload.length;
  });

  return Buffer.concat([header, ...frames.map((f) => f.payload)]);
}

function main() {
  const iconBuffer = buildIcoFile(sampleAppIcon);
  const trayBuffer = buildIcoFile(sampleTrayIcon);

  const iconPath = path.join(__dirname, 'icon.ico');
  const trayPath = path.join(__dirname, 'tray.ico');

  fs.writeFileSync(iconPath, iconBuffer);
  fs.writeFileSync(trayPath, trayBuffer);

  console.log(`图标生成完成: ${iconPath} (${iconBuffer.length} bytes), ${trayPath} (${trayBuffer.length} bytes)`);
}

main();
