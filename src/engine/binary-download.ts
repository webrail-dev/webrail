import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export const DEFAULT_MAX_DOWNLOAD_BYTES = 25 * 1024 * 1024; // 25 MiB
export const HARD_MAX_DOWNLOAD_BYTES = 100 * 1024 * 1024; // 100 MiB

export interface DownloadedFile {
  savedPath: string;
  filename: string;
  contentType: string;
  bytes: number;
  sha256: string;
  url: string;
  source: "direct_http" | "playwright_download" | "playwright_response";
}

export interface BinaryDownloadOptions {
  /** Explicit output file path OR existing directory path. */
  saveTo?: string;
  /** Output directory path (filename inferred safely from Content-Disposition or URL). */
  downloadDir?: string;
  /** Optional allowlist of root directories that output paths must stay strictly within. */
  allowedDownloadRoots?: string[];
  /** Maximum permitted file size in bytes (default 25 MiB, capped at 100 MiB). */
  maxDownloadBytes?: number;
  /** Optional sanitized filename hint (overrides URL/Content-Disposition inference when saving into a directory). */
  filenameHint?: string;
  /** Optional shared set of paths already claimed in this run to prevent multi-download collisions. */
  usedPaths?: Set<string>;
  /** Optional cancellation signal checked before committing staged files to final destinations. */
  signal?: AbortSignal;
}

export interface StagedBinaryDownload {
  tmpPath: string;
  /** Planned destination. `commit()` moves to the next free name (also in `file`) if it was taken meanwhile. */
  finalPath: string;
  file: DownloadedFile;
  commit: () => DownloadedFile;
  abort: () => void;
}

export interface BinaryDetectionResult {
  isBinary: boolean;
  mimeType: string;
  extension: string;
  reason: string;
}

const MIME_TO_EXT: Record<string, string> = {
  "application/pdf": "pdf",
  "application/x-pdf": "pdf",
  "image/png": "png",
  "image/jpeg": "jpg",
  "image/jpg": "jpg",
  "image/gif": "gif",
  "image/webp": "webp",
  "image/tiff": "tiff",
  "image/bmp": "bmp",
  "image/x-icon": "ico",
  "application/zip": "zip",
  "application/x-zip-compressed": "zip",
  "application/gzip": "gz",
  "application/octet-stream": "bin",
  "application/msword": "doc",
  "application/vnd.openxmlformats-officedocument.wordprocessingml.document": "docx",
  "application/vnd.ms-excel": "xls",
  "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": "xlsx",
  "application/vnd.ms-powerpoint": "ppt",
  "application/vnd.openxmlformats-officedocument.presentationml.presentation": "pptx",
  "text/csv": "csv",
  "audio/mpeg": "mp3",
  "video/mp4": "mp4",
};

const BINARY_MIME_EXACT = new Set([
  "application/pdf",
  "application/x-pdf",
  "application/octet-stream",
  "application/zip",
  "application/x-zip-compressed",
  "application/gzip",
  "application/x-gzip",
  "application/x-tar",
  "application/msword",
  "application/vnd.ms-excel",
  "application/vnd.ms-powerpoint",
  "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
  "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
  "application/vnd.openxmlformats-officedocument.presentationml.presentation",
]);

const BINARY_IMAGE_MIMES = new Set([
  "image/png",
  "image/jpeg",
  "image/jpg",
  "image/gif",
  "image/webp",
  "image/tiff",
  "image/bmp",
  "image/avif",
  "image/heic",
  "image/x-icon",
  "image/vnd.microsoft.icon",
]);

export function normalizeMimeType(raw?: string): string {
  if (!raw) return "";
  return raw.split(";")[0]?.trim().toLowerCase() ?? "";
}

export function detectMagicBytesMime(buf?: Buffer | Uint8Array): string | null {
  if (!buf || buf.byteLength < 4) return null;
  // %PDF-, which PDF readers also accept after a byte order mark or blank lines
  const head = Buffer.from(buf.buffer, buf.byteOffset, Math.min(buf.byteLength, 1024)).toString("latin1");
  if (/^(?:\xef\xbb\xbf)?[\s\x00]*%PDF-/.test(head)) {
    return "application/pdf";
  }
  // PNG: 89 50 4E 47 0D 0A 1A 0A
  if (
    buf.byteLength >= 8 &&
    buf[0] === 0x89 &&
    buf[1] === 0x50 &&
    buf[2] === 0x4e &&
    buf[3] === 0x47 &&
    buf[4] === 0x0d &&
    buf[5] === 0x0a &&
    buf[6] === 0x1a &&
    buf[7] === 0x0a
  ) {
    return "image/png";
  }
  // JPEG: FF D8 FF
  if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
    return "image/jpeg";
  }
  // GIF87a / GIF89a
  if (
    buf.byteLength >= 6 &&
    buf[0] === 0x47 &&
    buf[1] === 0x49 &&
    buf[2] === 0x46 &&
    buf[3] === 0x38 &&
    (buf[4] === 0x37 || buf[4] === 0x39) &&
    buf[5] === 0x61
  ) {
    return "image/gif";
  }
  // RIFF....WEBP
  if (
    buf.byteLength >= 12 &&
    buf[0] === 0x52 &&
    buf[1] === 0x49 &&
    buf[2] === 0x46 &&
    buf[3] === 0x46 &&
    buf[8] === 0x57 &&
    buf[9] === 0x45 &&
    buf[10] === 0x42 &&
    buf[11] === 0x50
  ) {
    return "image/webp";
  }
  // ZIP / Office Open XML: PK\x03\x04
  if (buf[0] === 0x50 && buf[1] === 0x4b && buf[2] === 0x03 && buf[3] === 0x04) {
    return "application/zip";
  }
  // GZIP: 1F 8B
  if (buf[0] === 0x1f && buf[1] === 0x8b) {
    return "application/gzip";
  }
  return null;
}

export function isAttachmentContentDisposition(header?: string): boolean {
  if (!header) return false;
  const dispositionType = header.split(";")[0]?.trim().toLowerCase() ?? "";
  return dispositionType === "attachment";
}

const HTML_LEADING_SNIFF_RE =
  /^(?:\ufeff)?[\s\x00]*(?:<!doctype\s+html\b|<html[\s>]|<head[\s>]|<body[\s>]|<title[\s>]|<meta[\s>]|<script[\s>]|<form[\s>]|<div[\s>]|<h1[\s>]|<!--)/i;

export function looksLikeHtmlPayload(buf?: Buffer | Uint8Array): boolean {
  if (!buf || buf.byteLength === 0) return false;
  // Never misclassify recognized binary magic bytes as HTML
  if (detectMagicBytesMime(buf)) return false;
  const sliceLen = Math.min(buf.byteLength, 2048);
  const sample = Buffer.from(buf.buffer, buf.byteOffset, sliceLen).toString("utf-8");
  return HTML_LEADING_SNIFF_RE.test(sample);
}

const STRICT_MAGIC_MIMES = new Set([
  "application/pdf",
  "application/x-pdf",
  "image/png",
  "image/jpeg",
  "image/jpg",
  "image/gif",
  "image/webp",
  "application/zip",
  "application/x-zip-compressed",
  "application/gzip",
  "application/x-gzip",
]);

const ZIP_CONTAINER_MIMES = new Set([
  "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
  "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
  "application/vnd.openxmlformats-officedocument.presentationml.presentation",
]);

function normalizeStrictMagicGroup(mime: string): string {
  const m = normalizeMimeType(mime);
  if (m === "application/x-pdf") return "application/pdf";
  if (m === "image/jpg") return "image/jpeg";
  if (m === "application/x-zip-compressed") return "application/zip";
  if (m === "application/x-gzip") return "application/gzip";
  return m;
}

export function detectBinaryContent(
  contentType?: string,
  contentDisposition?: string,
  rawBytes?: Buffer | Uint8Array,
): BinaryDetectionResult {
  const mime = normalizeMimeType(contentType);
  const isAttachment = isAttachmentContentDisposition(contentDisposition);
  const magicMime = detectMagicBytesMime(rawBytes);

  if (magicMime && mime !== "text/html" && mime !== "application/xhtml+xml") {
    // Magic bytes are authoritative over wrong/generic headers (e.g. PNG served as application/pdf -> image/png)
    const effectiveMime =
      ZIP_CONTAINER_MIMES.has(mime) && magicMime === "application/zip" ? mime : magicMime;
    return {
      isBinary: true,
      mimeType: effectiveMime,
      extension: MIME_TO_EXT[effectiveMime] ?? MIME_TO_EXT[magicMime] ?? "bin",
      reason: `magic_bytes:${magicMime}`,
    };
  }

  // If the payload itself looks like an HTML document (e.g. login wall with misconfigured Content-Type: application/pdf),
  // do NOT misclassify it as binary!
  if (rawBytes && rawBytes.byteLength > 0 && looksLikeHtmlPayload(rawBytes)) {
    return {
      isBinary: false,
      mimeType: "text/html",
      extension: "",
      reason: "html_payload_sniff",
    };
  }

  if (
    BINARY_MIME_EXACT.has(mime) ||
    BINARY_IMAGE_MIMES.has(mime) ||
    mime.startsWith("audio/") ||
    mime.startsWith("video/") ||
    mime.startsWith("font/")
  ) {
    return {
      isBinary: true,
      mimeType: mime,
      extension: MIME_TO_EXT[mime] ?? "bin",
      reason: `content_type:${mime}`,
    };
  }

  if (isAttachment && mime !== "text/html" && mime !== "application/xhtml+xml") {
    const effectiveMime = mime || magicMime || "application/octet-stream";
    return {
      isBinary: true,
      mimeType: effectiveMime,
      extension: MIME_TO_EXT[effectiveMime] ?? "bin",
      reason: "content_disposition:attachment",
    };
  }

  return {
    isBinary: false,
    mimeType: mime,
    extension: "",
    reason: "text_or_structured",
  };
}

export interface ValidateBinaryPayloadResult {
  effectiveContentType: string;
  magicMime: string | null;
}

export function validateBinaryPayload(
  buf: Buffer,
  meta: {
    contentType?: string;
    contentDisposition?: string;
    expectedContentTypes?: string[];
    url?: string;
    status?: number;
    classifyHtmlFailure?: (htmlSample: string) => { kind: string; reason: string } | null;
  } = {},
): ValidateBinaryPayloadResult {
  if (buf.byteLength === 0) {
    throw new Error("DOWNLOAD_FAILED: Downloaded response body was empty (0 bytes).");
  }

  const headerMime = normalizeMimeType(meta.contentType);
  const magicMime = detectMagicBytesMime(buf);
  const htmlExplicitlyAllowed = Boolean(
    meta.expectedContentTypes?.some((ct) => {
      const n = normalizeMimeType(ct);
      return n === "text/html" || n === "application/xhtml+xml";
    }),
  );

  // Check for HTML login/error pages BEFORE trusting Content-Type (catches login walls carrying Content-Type: application/pdf!)
  const isHtmlByHeader = headerMime === "text/html" || headerMime === "application/xhtml+xml";
  const isHtmlBySniff = !magicMime && looksLikeHtmlPayload(buf);
  if ((isHtmlByHeader || isHtmlBySniff) && !htmlExplicitlyAllowed) {
    const htmlSample = buf.toString("utf-8", 0, Math.min(buf.byteLength, 32_768));
    const failure = meta.classifyHtmlFailure?.(htmlSample) ?? null;
    if (failure?.kind === "auth_required") {
      throw new Error(`AUTH_REQUIRED: ${failure.reason}`);
    }
    if (failure?.kind === "bot_blocked" || failure?.kind === "geo_restricted") {
      throw new Error(`BOT_BLOCKED: ${failure.reason}`);
    }
    throw new Error(
      `UNEXPECTED_CONTENT_TYPE: Expected binary download but received HTML content${headerMime && !isHtmlByHeader ? ` (declared ${headerMime})` : ""} (possible login wall or error page).`,
    );
  }

  // Determine authoritative content type: magic bytes win over mismatched headers (except OOXML ZIP containers)
  const effectiveContentType = magicMime
    ? ZIP_CONTAINER_MIMES.has(headerMime) && magicMime === "application/zip"
      ? headerMime
      : magicMime
    : headerMime || "application/octet-stream";

  if (meta.expectedContentTypes !== undefined) {
    const cleanedExpected = meta.expectedContentTypes
      .map((s) => normalizeMimeType(s))
      .filter(Boolean);
    if (cleanedExpected.length === 0) {
      throw new Error(
        "INVALID_ARGS: expectedContentTypes must contain at least one valid MIME type.",
      );
    }

    let matched = false;
    for (const exp of cleanedExpected) {
      if (exp === "*/*") {
        matched = true;
        break;
      }
      if (STRICT_MAGIC_MIMES.has(exp)) {
        // Strict signature-bearing types (PDF, PNG, JPEG, GIF, WEBP, ZIP, GZIP) MUST match actual magic bytes!
        if (magicMime && normalizeStrictMagicGroup(magicMime) === normalizeStrictMagicGroup(exp)) {
          matched = true;
          break;
        }
        continue;
      }
      if (ZIP_CONTAINER_MIMES.has(exp)) {
        if (magicMime === "application/zip" && (!headerMime || headerMime === exp || headerMime === "application/zip" || headerMime === "application/octet-stream")) {
          matched = true;
          break;
        }
        continue;
      }
      if (exp.endsWith("/*")) {
        const prefix = exp.slice(0, -1);
        if (magicMime) {
          if (magicMime.startsWith(prefix)) {
            matched = true;
            break;
          }
        } else if (headerMime.startsWith(prefix)) {
          matched = true;
          break;
        }
        continue;
      }
      // Magic-less types (e.g. text/csv, application/json, application/octet-stream):
      // require matching header (or wildcard octet-stream) and NO conflicting binary magic signature
      if (effectiveContentType === exp || (headerMime === exp && !magicMime)) {
        matched = true;
        break;
      }
    }

    if (!matched) {
      throw new Error(
        `UNEXPECTED_CONTENT_TYPE: Downloaded content type "${effectiveContentType}"${headerMime && headerMime !== effectiveContentType ? ` (header declared "${headerMime}")` : ""} does not match expectedContentTypes (${cleanedExpected.join(", ")}).`,
      );
    }
  }

  return { effectiveContentType, magicMime };
}

export function isContentTypeAllowed(
  actualMime: string,
  expectedContentTypes?: string[],
): boolean {
  if (!expectedContentTypes || expectedContentTypes.length === 0) return true;
  const normActual = normalizeMimeType(actualMime);
  if (!normActual) return false;
  for (const rawExpected of expectedContentTypes) {
    const exp = normalizeMimeType(rawExpected);
    if (!exp) continue;
    if (exp === "*/*" || exp === normActual) return true;
    if (exp.endsWith("/*")) {
      const prefix = exp.slice(0, -1);
      if (normActual.startsWith(prefix)) return true;
    }
  }
  return false;
}

export function sanitizeFilename(raw: string, fallbackExt = "bin"): string {
  const base = path.basename(raw.replace(/\\/g, "/"));
  // Strip control characters, NUL bytes, quotes, path traversal remnants, and unsafe shell chars
  let cleaned = base
    .replace(/[\x00-\x1f\x7f<>:"/\\|?*]/g, "_")
    .replace(/^\.+/, "")
    .trim();
  if (!cleaned || cleaned === "." || cleaned === "..") {
    cleaned = `download.${fallbackExt.replace(/[^a-z0-9]/gi, "") || "bin"}`;
  }
  if (cleaned.length > 120) {
    const ext = path.extname(cleaned).slice(0, 16);
    const stem = cleaned.slice(0, Math.max(1, 120 - ext.length));
    cleaned = `${stem}${ext}`;
  }
  return cleaned;
}

export function parseContentDispositionFilename(header?: string): string | null {
  if (!header) return null;
  // RFC 5987: filename*=charset'language'percent-encoded-value
  const starMatch = header.match(/filename\*\s*=\s*([^;\r\n]+)/i);
  if (starMatch?.[1]) {
    const rawVal = starMatch[1].trim().replace(/^["']|["']$/g, "");
    const extParts = rawVal.match(/^([^']*)'([^']*)'(.*)$/);
    if (extParts) {
      const charset = (extParts[1] ?? "").trim().toLowerCase();
      const encoded = (extParts[3] ?? "").trim();
      if (encoded) {
        if (!charset || charset === "utf-8" || charset === "utf8" || charset === "us-ascii" || charset === "ascii") {
          try {
            const decoded = decodeURIComponent(encoded).trim();
            if (decoded) return decoded;
          } catch {
            return encoded;
          }
        } else if (charset === "iso-8859-1" || charset === "latin1") {
          try {
            const bytes: number[] = [];
            for (let i = 0; i < encoded.length; i++) {
              if (encoded[i] === "%" && i + 2 < encoded.length) {
                const hex = parseInt(encoded.slice(i + 1, i + 3), 16);
                if (!Number.isNaN(hex)) {
                  bytes.push(hex);
                  i += 2;
                  continue;
                }
              }
              bytes.push(encoded.charCodeAt(i) & 0xff);
            }
            const decoded = Buffer.from(bytes).toString("latin1").trim();
            if (decoded) return decoded;
          } catch {
            return encoded;
          }
        } else {
          try {
            const decoded = decodeURIComponent(encoded).trim();
            if (decoded) return decoded;
          } catch {
            return encoded;
          }
        }
      }
    } else if (rawVal) {
      try {
        const decoded = decodeURIComponent(rawVal).trim();
        if (decoded) return decoded;
      } catch {
        return rawVal;
      }
    }
  }
  const plainMatch = header.match(/filename\s*=\s*(?:"([^"]+)"|'([^']+)'|([^;\r\n]+))/i);
  const candidate = plainMatch?.[1] ?? plainMatch?.[2] ?? plainMatch?.[3];
  return candidate?.trim() ? candidate.trim() : null;
}

export function inferDownloadFilename(
  rawUrl: string,
  contentDisposition?: string,
  contentType?: string,
  fallbackBase = "download",
): string {
  const mime = normalizeMimeType(contentType);
  const ext = MIME_TO_EXT[mime] ?? "bin";

  const dispName = parseContentDispositionFilename(contentDisposition);
  if (dispName) {
    const safe = sanitizeFilename(dispName, ext);
    if (path.extname(safe)) return safe;
    return `${safe}.${ext}`;
  }

  try {
    const u = new URL(rawUrl);
    const segments = u.pathname.split("/").filter(Boolean);
    const lastSeg = segments[segments.length - 1];
    if (lastSeg) {
      let decoded = lastSeg;
      try {
        decoded = decodeURIComponent(lastSeg);
      } catch {
        // keep raw segment
      }
      const safe = sanitizeFilename(decoded, ext);
      if (path.extname(safe) && safe.length > 1) {
        return safe;
      }
      if (safe && safe !== "download") {
        return `${safe}.${ext}`;
      }
    }
  } catch {
    // ignore malformed URL
  }

  const safeBase = sanitizeFilename(fallbackBase, ext).replace(/\.[^.]+$/, "");
  return `${safeBase || "download"}.${ext}`;
}

export function clampMaxDownloadBytes(requested?: number): number {
  if (requested === undefined) return DEFAULT_MAX_DOWNLOAD_BYTES;
  if (!Number.isFinite(requested) || requested <= 0) {
    throw new Error("INVALID_DOWNLOAD_LIMIT: maxDownloadBytes must be a positive number.");
  }
  return Math.min(Math.floor(requested), HARD_MAX_DOWNLOAD_BYTES);
}

function isPathWithinRoot(candidateAbs: string, rootAbs: string): boolean {
  const rel = path.relative(rootAbs, candidateAbs);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
}

function assertNoSymlinkAncestors(targetDir: string, stopAt?: string): void {
  const resolved = path.resolve(targetDir);
  const root = path.parse(resolved).root;
  const parts: string[] = [];
  let cur = resolved;
  while (cur !== root) {
    parts.unshift(cur);
    if (stopAt && cur === stopAt) break;
    const parent = path.dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
  // Check only the portion below existing canonicalized roots or check target itself + created suffix
  for (const p of parts) {
    try {
      const st = fs.lstatSync(p);
      if (st.isSymbolicLink()) {
        // On macOS /var -> /private/var and /tmp -> /private/tmp are standard OS symlinks;
        // only reject symlinks at or below stopAt (allowed root) or at the final directory component.
        if (stopAt && isPathWithinRoot(p, stopAt) && p !== stopAt) {
          throw new Error(`INVALID_DOWNLOAD_PATH: Symlink directory component "${p}" is not permitted.`);
        }
      }
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === "ENOENT") break;
      throw err;
    }
  }
}

function ensureSafeDirectory(dirPath: string, allowedRoots?: string[]): string {
  if (!dirPath || /[\x00-\x1f\x7f]/.test(dirPath)) {
    throw new Error("INVALID_DOWNLOAD_PATH: Download directory path is empty or contains control characters.");
  }
  const absDir = path.resolve(dirPath);

  let canonicalAllowedRoots: string[] | null = null;
  if (allowedRoots && allowedRoots.length > 0) {
    canonicalAllowedRoots = allowedRoots.map((r) => {
      const resolvedRoot = path.resolve(r);
      return fs.existsSync(resolvedRoot) ? fs.realpathSync(resolvedRoot) : resolvedRoot;
    });
  }

  // Check whether absDir exists OR is a dangling symlink (fs.existsSync follows symlinks and returns false on dangling symlinks!)
  let existingDirLstat: fs.Stats | null = null;
  try {
    existingDirLstat = fs.lstatSync(absDir);
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code !== "ENOENT") {
      throw err;
    }
  }
  if (existingDirLstat) {
    if (existingDirLstat.isSymbolicLink()) {
      throw new Error(`INVALID_DOWNLOAD_PATH: Symlink download directory "${absDir}" is not permitted.`);
    }
    if (!existingDirLstat.isDirectory()) {
      throw new Error(`INVALID_DOWNLOAD_PATH: "${absDir}" is not a directory.`);
    }
  } else {
    // Walk up to the nearest existing ancestor (checking lstat so dangling symlinks along the path are caught)
    let ancestor = path.dirname(absDir);
    while (true) {
      try {
        const ancLstat = fs.lstatSync(ancestor);
        if (ancLstat.isSymbolicLink() && canonicalAllowedRoots) {
          const ancRealParent = fs.realpathSync(path.dirname(ancestor));
          const ancViaRealParent = path.join(ancRealParent, path.basename(ancestor));
          if (canonicalAllowedRoots.some((root) => isPathWithinRoot(ancViaRealParent, root) && ancViaRealParent !== root)) {
            throw new Error(`INVALID_DOWNLOAD_PATH: Symlink ancestor directory "${ancestor}" is not permitted.`);
          }
        }
        break;
      } catch (err) {
        if ((err as NodeJS.ErrnoException)?.code !== "ENOENT") {
          throw err;
        }
      }
      const parent = path.dirname(ancestor);
      if (parent === ancestor) break;
      ancestor = parent;
    }
    if (canonicalAllowedRoots) {
      const realAncestor = fs.realpathSync(ancestor);
      const relFromAncestor = path.relative(ancestor, absDir);
      const projected = path.resolve(realAncestor, relFromAncestor);
      if (!canonicalAllowedRoots.some((root) => isPathWithinRoot(projected, root))) {
        throw new Error(
          `INVALID_DOWNLOAD_PATH: Download directory "${absDir}" is outside allowed download roots.`,
        );
      }
    }
    fs.mkdirSync(absDir, { recursive: true, mode: 0o700 });
  }

  const realDir = fs.realpathSync(absDir);
  if (canonicalAllowedRoots) {
    const matchingRoot = canonicalAllowedRoots.find((root) => isPathWithinRoot(realDir, root));
    if (!matchingRoot) {
      throw new Error(
        `INVALID_DOWNLOAD_PATH: Download directory "${absDir}" resolves outside allowed download roots.`,
      );
    }
    assertNoSymlinkAncestors(realDir, matchingRoot);
  }
  return realDir;
}

interface DownloadDestination {
  finalPath: string;
  dir: string;
  filename: string;
  /** True only when the user named this exact file; a name picked for them never replaces a file. */
  overwrite: boolean;
  /** The folder already holds this exact file, so nothing has to be written. */
  alreadySaved?: boolean;
}

type FileContent = Pick<DownloadedFile, "bytes" | "sha256">;

function hasSameContent(filePath: string, content: FileContent): boolean {
  try {
    const st = fs.lstatSync(filePath);
    if (!st.isFile() || st.size !== content.bytes) return false;
    return crypto.createHash("sha256").update(fs.readFileSync(filePath)).digest("hex") === content.sha256;
  } catch {
    return false;
  }
}

function allocateCollisionFreeDestination(
  safeDir: string,
  desiredFilename: string,
  usedPaths?: Set<string>,
  overwrite = false,
  content?: FileContent,
): DownloadDestination {
  const initialPath = path.join(safeDir, desiredFilename);
  if (!isPathWithinRoot(initialPath, safeDir)) {
    throw new Error("INVALID_DOWNLOAD_PATH: Resolved filename escapes target directory.");
  }
  if (!usedPaths?.has(initialPath) && (!isExistingFile(initialPath) || overwrite)) {
    usedPaths?.add(initialPath);
    return { finalPath: initialPath, dir: safeDir, filename: desiredFilename, overwrite };
  }
  if (content && !usedPaths?.has(initialPath) && hasSameContent(initialPath, content)) {
    usedPaths?.add(initialPath);
    return { finalPath: initialPath, dir: safeDir, filename: desiredFilename, overwrite, alreadySaved: true };
  }
  const ext = path.extname(desiredFilename);
  const stem = ext ? desiredFilename.slice(0, -ext.length) : desiredFilename;
  for (let n = 2; n <= 10_000; n++) {
    const candidateName = `${stem}-${n}${ext}`;
    const candidatePath = path.join(safeDir, candidateName);
    if (!isPathWithinRoot(candidatePath, safeDir)) {
      throw new Error("INVALID_DOWNLOAD_PATH: Resolved filename escapes target directory.");
    }
    if (!usedPaths?.has(candidatePath) && !isExistingFile(candidatePath)) {
      usedPaths?.add(candidatePath);
      return { finalPath: candidatePath, dir: safeDir, filename: candidateName, overwrite: false };
    }
  }
  throw new Error("INVALID_DOWNLOAD_PATH: Exhausted unique filename candidates in target directory.");
}

export function resolveSafeDownloadDestination(
  inferredFilename: string,
  opts: BinaryDownloadOptions = {},
  content?: FileContent,
): DownloadDestination {
  const safeHint = opts.filenameHint
    ? sanitizeFilename(opts.filenameHint, path.extname(inferredFilename).replace(/^\./, "") || "bin")
    : sanitizeFilename(inferredFilename);

  if (opts.saveTo !== undefined) {
    if (typeof opts.saveTo !== "string" || !opts.saveTo.trim() || /[\x00-\x1f\x7f]/.test(opts.saveTo)) {
      throw new Error("INVALID_DOWNLOAD_PATH: saveTo must be a valid file or directory path.");
    }
    const rawSaveTo = opts.saveTo.trim();
    const absSave = path.resolve(rawSaveTo);
    const endsWithSep = rawSaveTo.endsWith("/") || rawSaveTo.endsWith(path.sep);

    // Treat saveTo as directory if it ends with separator or already exists as a directory
    let treatAsDir = endsWithSep;
    if (!treatAsDir) {
      try {
        const lst = fs.lstatSync(absSave);
        if (lst.isSymbolicLink()) {
          throw new Error(`INVALID_DOWNLOAD_PATH: Refused to write to symlink "${absSave}".`);
        }
        if (lst.isDirectory()) {
          treatAsDir = true;
        }
      } catch (err) {
        if ((err as NodeJS.ErrnoException)?.code !== "ENOENT") {
          throw err;
        }
      }
    }

    if (treatAsDir) {
      const safeDir = ensureSafeDirectory(absSave, opts.allowedDownloadRoots);
      return allocateCollisionFreeDestination(safeDir, safeHint, opts.usedPaths, false, content);
    }

    const parentDir = path.dirname(absSave);
    const safeDir = ensureSafeDirectory(parentDir, opts.allowedDownloadRoots);
    const rawBase = path.basename(absSave);
    if (!rawBase || rawBase === "." || rawBase === ".." || /[\\/]/.test(rawBase)) {
      throw new Error("INVALID_DOWNLOAD_PATH: Target filename contains unsafe characters.");
    }
    return allocateCollisionFreeDestination(safeDir, rawBase, opts.usedPaths, true);
  }

  if (opts.downloadDir !== undefined) {
    const safeDir = ensureSafeDirectory(opts.downloadDir, opts.allowedDownloadRoots);
    return allocateCollisionFreeDestination(safeDir, safeHint, opts.usedPaths, false, content);
  }

  // Default isolated per-user temporary download directory
  const uid = typeof process.getuid === "function" ? process.getuid() : undefined;
  const shared = path.join(os.tmpdir(), `webrail-downloads-${uid ?? "user"}`);
  const there = fs.lstatSync(shared, { throwIfNoEntry: false });
  // Everybody on a computer may put something into its folder for temporary files, also under this name.
  const isOurs = uid === undefined || !there || (there.isDirectory() && there.uid === uid && (there.mode & 0o022) === 0);
  const baseTmp = ensureSafeDirectory(isOurs ? shared : path.join(os.homedir(), ".webrail", "downloads"), opts.allowedDownloadRoots);
  const uniqueName = `${crypto.randomUUID().slice(0, 8)}-${safeHint}`;
  const finalPath = path.join(baseTmp, uniqueName);
  opts.usedPaths?.add(finalPath);
  return { finalPath, dir: baseTmp, filename: safeHint, overwrite: false };
}

/** Throws when the path is a symlink or directory, which a download must never replace. */
function isExistingFile(filePath: string): boolean {
  try {
    const lst = fs.lstatSync(filePath);
    if (lst.isSymbolicLink() || lst.isDirectory()) {
      throw new Error(`INVALID_DOWNLOAD_PATH: Refused to overwrite symlink or directory "${filePath}".`);
    }
    return true;
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === "ENOENT") return false;
    throw err;
  }
}

const NO_HARD_LINK_CODES = new Set(["EPERM", "ENOTSUP", "EOPNOTSUPP", "ENOSYS", "EMLINK", "EXDEV", "EACCES"]);

/** Moves `tmpPath` to `finalPath`, failing with EEXIST instead of replacing whatever is there. */
function moveWithoutReplacing(tmpPath: string, finalPath: string): void {
  try {
    fs.linkSync(tmpPath, finalPath);
  } catch (err) {
    if (!NO_HARD_LINK_CODES.has((err as NodeJS.ErrnoException)?.code ?? "")) throw err;
    // Filesystem without hard links: an exclusive create still cannot replace an existing file.
    const fd = fs.openSync(finalPath, "wx", 0o600);
    try {
      fs.writeFileSync(fd, fs.readFileSync(tmpPath));
      fs.fsyncSync(fd);
    } catch (copyErr) {
      fs.unlinkSync(finalPath);
      throw copyErr;
    } finally {
      fs.closeSync(fd);
    }
  }
  fs.unlinkSync(tmpPath);
}

/**
 * Wraps a fully written temp file as a staged download. The directory may change between staging and
 * commit, so commit re-resolves the name whenever another file has claimed it.
 */
function stageTempFile(
  tmpPath: string,
  dest: DownloadDestination,
  inferredFilename: string,
  meta: Omit<DownloadedFile, "savedPath" | "filename">,
  opts: BinaryDownloadOptions,
): StagedBinaryDownload {
  if (!dest.overwrite) {
    // The content is known now, so a file that is already in the folder is not saved twice.
    opts.usedPaths?.delete(dest.finalPath);
    dest = resolveSafeDownloadDestination(inferredFilename, opts, meta);
  }
  const file: DownloadedFile = { savedPath: dest.finalPath, filename: dest.filename, ...meta };
  let finalized = false;
  const abort = () => {
    if (finalized) return;
    finalized = true;
    try {
      fs.unlinkSync(tmpPath);
    } catch {
      // ignore cleanup error
    }
    opts.usedPaths?.delete(file.savedPath);
  };
  const place = () => {
    let target = dest;
    for (let attempt = 0; ; attempt++) {
      if (target.overwrite) {
        isExistingFile(target.finalPath);
        fs.renameSync(tmpPath, target.finalPath);
        return;
      }
      if (target.alreadySaved && hasSameContent(target.finalPath, meta)) {
        fs.unlinkSync(tmpPath);
        return;
      }
      try {
        moveWithoutReplacing(tmpPath, target.finalPath);
        return;
      } catch (err) {
        if ((err as NodeJS.ErrnoException)?.code !== "EEXIST" || attempt >= 100) throw err;
      }
      target = resolveSafeDownloadDestination(inferredFilename, opts);
      opts.usedPaths?.delete(file.savedPath);
      file.savedPath = target.finalPath;
      file.filename = target.filename;
    }
  };
  const commit = (): DownloadedFile => {
    if (finalized) return file;
    try {
      if (opts.signal?.aborted) {
        throw new Error("DOWNLOAD_FAILED: Download cancelled before committing file.");
      }
      place();
      finalized = true;
      return file;
    } catch (err) {
      abort();
      throw err;
    }
  };
  return { tmpPath, finalPath: dest.finalPath, file, commit, abort };
}

export function stageBinaryFileSafely(
  buffer: Buffer,
  meta: {
    url: string;
    contentType: string;
    contentDisposition?: string;
    source: DownloadedFile["source"];
    fallbackBase?: string;
  },
  opts: BinaryDownloadOptions = {},
): StagedBinaryDownload {
  if (opts.signal?.aborted) {
    throw new Error("DOWNLOAD_FAILED: Download cancelled before writing file.");
  }
  const maxBytes = clampMaxDownloadBytes(opts.maxDownloadBytes);
  if (buffer.byteLength === 0) {
    throw new Error("DOWNLOAD_FAILED: Downloaded response body was empty (0 bytes).");
  }
  if (buffer.byteLength > maxBytes) {
    throw new Error(
      `DOWNLOAD_TOO_LARGE: Downloaded file (${buffer.byteLength} bytes) exceeds maxDownloadBytes (${maxBytes} bytes).`,
    );
  }

  const detected = detectBinaryContent(meta.contentType, meta.contentDisposition, buffer);
  const effectiveContentType =
    (detected.isBinary ? detected.mimeType : normalizeMimeType(meta.contentType)) ||
    "application/octet-stream";
  const inferred = inferDownloadFilename(
    meta.url,
    meta.contentDisposition,
    effectiveContentType,
    meta.fallbackBase ?? "download",
  );
  const dest = resolveSafeDownloadDestination(inferred, opts);
  const sha256 = crypto.createHash("sha256").update(buffer).digest("hex");

  const tmpName = `.webrail-dl-${process.pid}-${crypto.randomBytes(6).toString("hex")}.tmp`;
  const tmpPath = path.join(dest.dir, tmpName);
  const openFlags =
    fs.constants.O_CREAT |
    fs.constants.O_EXCL |
    fs.constants.O_WRONLY |
    (typeof fs.constants.O_NOFOLLOW === "number" ? fs.constants.O_NOFOLLOW : 0);

  let fd: number | null = null;
  try {
    fd = fs.openSync(tmpPath, openFlags, 0o600);
    let offset = 0;
    while (offset < buffer.byteLength) {
      offset += fs.writeSync(fd, buffer, offset, buffer.byteLength - offset);
    }
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = null;
  } catch (err) {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore close error
      }
    }
    try {
      fs.unlinkSync(tmpPath);
    } catch {
      // ignore cleanup error
    }
    opts.usedPaths?.delete(dest.finalPath);
    throw err;
  }

  return stageTempFile(
    tmpPath,
    dest,
    inferred,
    {
      contentType: effectiveContentType,
      bytes: buffer.byteLength,
      sha256,
      url: meta.url,
      source: meta.source,
    },
    opts,
  );
}

export function writeBinaryFileSafely(
  buffer: Buffer,
  meta: {
    url: string;
    contentType: string;
    contentDisposition?: string;
    source: DownloadedFile["source"];
    fallbackBase?: string;
  },
  opts: BinaryDownloadOptions = {},
): DownloadedFile {
  const staged = stageBinaryFileSafely(buffer, meta, opts);
  return staged.commit();
}

export interface PlaywrightDownloadLike {
  url(): string;
  suggestedFilename(): string;
  saveAs(path: string): Promise<void>;
  failure?: () => Promise<string | null>;
}

export async function stagePlaywrightDownload(
  download: PlaywrightDownloadLike,
  meta: {
    contentType?: string;
    contentDisposition?: string;
    fallbackUrl?: string;
    expectedContentTypes?: string[];
    classifyHtmlFailure?: (htmlSample: string) => { kind: string; reason: string } | null;
  } = {},
  opts: BinaryDownloadOptions = {},
): Promise<StagedBinaryDownload> {
  if (opts.signal?.aborted) {
    throw new Error("DOWNLOAD_FAILED: Download cancelled before saving browser file.");
  }
  const maxBytes = clampMaxDownloadBytes(opts.maxDownloadBytes);
  const dlUrl =
    (typeof download.url === "function" ? download.url() : "") || meta.fallbackUrl || "";
  const suggested =
    (typeof download.suggestedFilename === "function" ? download.suggestedFilename() : "") || "";
  const inferred = suggested
    ? sanitizeFilename(suggested)
    : inferDownloadFilename(dlUrl, meta.contentDisposition, meta.contentType);
  const dest = resolveSafeDownloadDestination(inferred, opts);

  const tmpName = `.webrail-pw-dl-${process.pid}-${crypto.randomBytes(6).toString("hex")}.tmp`;
  const tmpPath = path.join(dest.dir, tmpName);
  try {
    await download.saveAs(tmpPath);
    if (opts.signal?.aborted) {
      throw new Error("DOWNLOAD_FAILED: Download cancelled while saving browser file.");
    }
    if (typeof download.failure === "function") {
      const failReason = await download.failure().catch(() => null);
      if (failReason) {
        throw new Error(`DOWNLOAD_FAILED: Browser download failed (${failReason}).`);
      }
    }
    const lst = fs.lstatSync(tmpPath);
    if (lst.isSymbolicLink() || !lst.isFile()) {
      throw new Error("INVALID_DOWNLOAD_PATH: Saved download is not a regular file.");
    }
    if (lst.size === 0) {
      throw new Error("DOWNLOAD_FAILED: Browser download produced an empty file (0 bytes).");
    }
    if (lst.size > maxBytes) {
      throw new Error(
        `DOWNLOAD_TOO_LARGE: Downloaded file (${lst.size} bytes) exceeds maxDownloadBytes (${maxBytes} bytes).`,
      );
    }
    const buf = fs.readFileSync(tmpPath);
    const { effectiveContentType } = validateBinaryPayload(buf, {
      contentType: meta.contentType,
      contentDisposition: meta.contentDisposition,
      expectedContentTypes: meta.expectedContentTypes,
      url: dlUrl,
      classifyHtmlFailure: meta.classifyHtmlFailure,
    });

    const sha256 = crypto.createHash("sha256").update(buf).digest("hex");
    try {
      fs.chmodSync(tmpPath, 0o600);
    } catch {
      // ignore chmod errors on filesystems without POSIX permissions
    }

    return stageTempFile(
      tmpPath,
      dest,
      inferred,
      {
        contentType: effectiveContentType,
        bytes: buf.byteLength,
        sha256,
        url: dlUrl,
        source: "playwright_download",
      },
      opts,
    );
  } catch (err) {
    try {
      fs.unlinkSync(tmpPath);
    } catch {
      // ignore cleanup error
    }
    opts.usedPaths?.delete(dest.finalPath);
    throw err;
  }
}

export async function finalizePlaywrightDownload(
  download: PlaywrightDownloadLike,
  meta: {
    contentType?: string;
    contentDisposition?: string;
    fallbackUrl?: string;
    expectedContentTypes?: string[];
    classifyHtmlFailure?: (htmlSample: string) => { kind: string; reason: string } | null;
  } = {},
  opts: BinaryDownloadOptions = {},
): Promise<DownloadedFile> {
  const staged = await stagePlaywrightDownload(download, meta, opts);
  return staged.commit();
}
