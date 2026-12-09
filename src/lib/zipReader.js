/**
 * ExtensionLedger - Native Client-Side ZIP Reader
 * 100% self-contained, zero external dependencies.
 * Uses native web standards (DataView, DecompressionStream 'deflate-raw').
 * Runs securely in Chrome, Edge, and modern Node.js environments.
 */

const SIGNATURES = {
  LOCAL_FILE: 0x04034b50,
  CENTRAL_DIRECTORY: 0x02014b50,
  END_OF_CENTRAL_DIRECTORY: 0x06054b50
};

// Maximum decompressed file limit to prevent zip bombs (e.g. 50MB)
const MAX_TOTAL_UNCOMPRESSED_BYTES = 50 * 1024 * 1024;

export class ZipEntry {
  constructor(name, uncompressedSize, compressedSize, compressionMethod, localOffset, buffer) {
    this.name = name;
    this.uncompressedSize = uncompressedSize;
    this.compressedSize = compressedSize;
    this.compressionMethod = compressionMethod;
    this.localOffset = localOffset;
    this._buffer = buffer;
    this.isDirectory = name.endsWith('/');
  }

  /**
   * Decompress and read raw bytes
   * @returns {Promise<Uint8Array>}
   */
  async readBytes() {
    if (this.isDirectory || this.uncompressedSize === 0) {
      return new Uint8Array(0);
    }

    const view = new DataView(this._buffer.buffer, this._buffer.byteOffset, this._buffer.byteLength);
    const localSig = view.getUint32(this.localOffset, true);
    if (localSig !== SIGNATURES.LOCAL_FILE) {
      throw new Error(`Invalid local file header signature at offset ${this.localOffset}`);
    }

    const fileNameLen = view.getUint16(this.localOffset + 26, true);
    const extraLen = view.getUint16(this.localOffset + 28, true);
    const dataOffset = this.localOffset + 30 + fileNameLen + extraLen;

    const compressedSlice = this._buffer.subarray(dataOffset, dataOffset + this.compressedSize);

    if (this.compressionMethod === 0) {
      // Stored (uncompressed)
      return compressedSlice;
    } else if (this.compressionMethod === 8) {
      // Deflated
      const ds = new DecompressionStream('deflate-raw');
      const writer = ds.writable.getWriter();
      writer.write(compressedSlice);
      writer.close();
      const decompressedBuffer = await new Response(ds.readable).arrayBuffer();
      return new Uint8Array(decompressedBuffer);
    } else {
      throw new Error(`Unsupported compression method ${this.compressionMethod} for file: ${this.name}`);
    }
  }

  /**
   * Decompress and decode as UTF-8 text
   * @returns {Promise<string>}
   */
  async readText() {
    const bytes = await this.readBytes();
    const decoder = new TextDecoder('utf-8', { fatal: false });
    return decoder.decode(bytes);
  }
}

export class ZipArchive {
  /**
   * @param {Map<string, ZipEntry>} entries 
   */
  constructor(entries) {
    this.entries = entries;
  }

  /**
   * List all file paths in the archive
   * @returns {string[]}
   */
  getFileNames() {
    return Array.from(this.entries.keys()).filter(k => !this.entries.get(k).isDirectory);
  }

  /**
   * Get an entry by relative path
   * @param {string} path 
   * @returns {ZipEntry|undefined}
   */
  getEntry(path) {
    // Normalize path separators
    const normalized = path.replace(/\\/g, '/');
    return this.entries.get(normalized);
  }

  /**
   * Read manifest.json from extension archive
   * @returns {Promise<Object|null>}
   */
  async readManifest() {
    // Try exact root or first level folder manifest
    let entry = this.getEntry('manifest.json');
    if (!entry) {
      for (const [name, ent] of this.entries.entries()) {
        if (name.endsWith('/manifest.json') && name.split('/').length === 2) {
          entry = ent;
          break;
        }
      }
    }

    if (!entry) return null;
    const text = await entry.readText();
    return JSON.parse(text);
  }
}

function uint8ToBase64(u8) {
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(u8).toString('base64');
  }
  let binary = '';
  for (let i = 0; i < u8.length; i++) {
    binary += String.fromCharCode(u8[i]);
  }
  return btoa(binary);
}

function readVarint(bytes, offset) {
  let result = 0;
  let shift = 0;
  let pos = offset;
  while (pos < bytes.length) {
    const b = bytes[pos++];
    result |= (b & 0x7f) << shift;
    if ((b & 0x80) === 0) {
      return { value: result >>> 0, nextOffset: pos };
    }
    shift += 7;
    if (shift > 35) break;
  }
  return { value: 0, nextOffset: bytes.length };
}

function parseCrx3PublicKey(headerBytes) {
  let pos = 0;
  while (pos < headerBytes.length) {
    const tagRes = readVarint(headerBytes, pos);
    const tag = tagRes.value;
    pos = tagRes.nextOffset;
    const fieldNum = tag >>> 3;
    const wireType = tag & 0x07;

    if (wireType === 2) {
      const lenRes = readVarint(headerBytes, pos);
      const len = lenRes.value;
      pos = lenRes.nextOffset;
      const slice = headerBytes.subarray(pos, pos + len);
      pos += len;

      // Field 2 = sha256_with_rsa, Field 3 = sha256_with_ecdsa (AsymmetricKeyProof)
      if (fieldNum === 2 || fieldNum === 3) {
        let subPos = 0;
        while (subPos < slice.length) {
          const subTagRes = readVarint(slice, subPos);
          const subField = subTagRes.value >>> 3;
          const subWire = subTagRes.value & 0x07;
          subPos = subTagRes.nextOffset;
          if (subWire === 2) {
            const subLenRes = readVarint(slice, subPos);
            const subLen = subLenRes.value;
            subPos = subLenRes.nextOffset;
            if (subField === 1 && subLen > 0) {
              return uint8ToBase64(slice.subarray(subPos, subPos + subLen));
            }
            subPos += subLen;
          } else if (subWire === 0) {
            subPos = readVarint(slice, subPos).nextOffset;
          } else {
            break;
          }
        }
      }
    } else if (wireType === 0) {
      pos = readVarint(headerBytes, pos).nextOffset;
    } else {
      break;
    }
  }
  return null;
}

/**
 * Unwraps CRX2/CRX3 Chrome Extension package headers if present,
 * extracting the embedded developer public signing key and raw ZIP payload.
 * @param {ArrayBuffer|Uint8Array} inputBuffer
 * @returns {{ isCrx: boolean, crxVersion: number|null, developerPublicKey: string|null, zipBytes: Uint8Array }}
 */
export function extractCrxPayload(inputBuffer) {
  const bytes = inputBuffer instanceof Uint8Array
    ? inputBuffer
    : new Uint8Array(inputBuffer);

  // Check for "Cr24" magic header
  if (
    bytes.length >= 16 &&
    bytes[0] === 0x43 && // 'C'
    bytes[1] === 0x72 && // 'r'
    bytes[2] === 0x32 && // '2'
    bytes[3] === 0x34    // '4'
  ) {
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const version = view.getUint32(4, true);

    if (version === 3) {
      const headerSize = view.getUint32(8, true);
      const zipStart = 12 + headerSize;
      if (zipStart > bytes.length) {
        throw new Error('Corrupted CRX3 archive: header extends past end of file');
      }
      const headerBytes = bytes.subarray(12, zipStart);
      const developerPublicKey = parseCrx3PublicKey(headerBytes);
      return {
        isCrx: true,
        crxVersion: 3,
        developerPublicKey,
        zipBytes: bytes.subarray(zipStart)
      };
    }

    if (version === 2) {
      const pubKeyLen = view.getUint32(8, true);
      const sigLen = view.getUint32(12, true);
      const zipStart = 16 + pubKeyLen + sigLen;
      if (zipStart > bytes.length) {
        throw new Error('Corrupted CRX2 archive: header extends past end of file');
      }
      const developerPublicKey = pubKeyLen > 0
        ? uint8ToBase64(bytes.subarray(16, 16 + pubKeyLen))
        : null;
      return {
        isCrx: true,
        crxVersion: 2,
        developerPublicKey,
        zipBytes: bytes.subarray(zipStart)
      };
    }

    throw new Error(`Unsupported CRX format version: ${version}`);
  }

  return {
    isCrx: false,
    crxVersion: null,
    developerPublicKey: null,
    zipBytes: bytes
  };
}

/**
 * Parses a ZIP or CRX2/CRX3 file buffer into an inspectable ZipArchive.
 * @param {ArrayBuffer|Uint8Array} inputBuffer 
 * @returns {Promise<ZipArchive>}
 */
export async function parseZip(inputBuffer) {
  const crx = extractCrxPayload(inputBuffer);
  const bytes = crx.zipBytes;

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

  // 1. Locate End of Central Directory (EOCD) signature from the end
  let eocdOffset = -1;
  const maxScan = Math.min(bytes.length, 65557 + 22);
  for (let i = bytes.length - 22; i >= bytes.length - maxScan; i--) {
    if (view.getUint32(i, true) === SIGNATURES.END_OF_CENTRAL_DIRECTORY) {
      eocdOffset = i;
      break;
    }
  }

  if (eocdOffset === -1) {
    throw new Error('Not a valid ZIP archive: End of Central Directory record not found');
  }

  const totalEntries = view.getUint16(eocdOffset + 10, true);
  const cdSize = view.getUint32(eocdOffset + 12, true);
  const cdOffset = view.getUint32(eocdOffset + 16, true);

  if (cdOffset + cdSize > bytes.length) {
    throw new Error('Corrupted ZIP: Central Directory extends past end of file');
  }

  let curOffset = cdOffset;
  const entries = new Map();
  let totalDecompressedSize = 0;
  const textDecoder = new TextDecoder('utf-8');

  for (let i = 0; i < totalEntries; i++) {
    const sig = view.getUint32(curOffset, true);
    if (sig !== SIGNATURES.CENTRAL_DIRECTORY) {
      break;
    }

    const compressionMethod = view.getUint16(curOffset + 10, true);
    const compressedSize = view.getUint32(curOffset + 20, true);
    const uncompressedSize = view.getUint32(curOffset + 24, true);
    const fileNameLen = view.getUint16(curOffset + 28, true);
    const extraLen = view.getUint16(curOffset + 30, true);
    const commentLen = view.getUint16(curOffset + 32, true);
    const localHeaderOffset = view.getUint32(curOffset + 42, true);

    const nameBytes = bytes.subarray(curOffset + 46, curOffset + 46 + fileNameLen);
    const fileName = textDecoder.decode(nameBytes).replace(/\\/g, '/');

    totalDecompressedSize += uncompressedSize;
    if (totalDecompressedSize > MAX_TOTAL_UNCOMPRESSED_BYTES) {
      throw new Error(`ZIP extraction halted: uncompressed size exceeds security threshold of ${MAX_TOTAL_UNCOMPRESSED_BYTES / 1024 / 1024} MB`);
    }

    const entry = new ZipEntry(
      fileName,
      uncompressedSize,
      compressedSize,
      compressionMethod,
      localHeaderOffset,
      bytes
    );

    entries.set(fileName, entry);
    curOffset += 46 + fileNameLen + extraLen + commentLen;
  }

  const archive = new ZipArchive(entries);
  archive.crxMetadata = {
    isCrx: crx.isCrx,
    crxVersion: crx.crxVersion,
    developerPublicKey: crx.developerPublicKey
  };
  return archive;
}
