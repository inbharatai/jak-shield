/**
 * Minimal ambient types for the `jpeg-js` pure-JS JPEG codec (the package ships
 * no bundled types). We only use `decode` (JPEG → RGBA pixels, needed for ELA +
 * perceptual-hash) and `encode` (RGBA → JPEG at a chosen quality, needed for
 * error-level analysis re-compression). PNG types come from `pngjs` itself.
 */
declare module 'jpeg-js' {
  export interface RawImageData {
    width: number;
    height: number;
    data: Uint8Array | Buffer;
  }
  export interface DecodedImage {
    width: number;
    height: number;
    data: Uint8Array;
    exifBuffer?: Buffer;
    comments?: string[];
  }
  export function decode(jpegData: Uint8Array | Buffer, opts?: { useTArray?: boolean }): DecodedImage;
  export function encode(imageData: RawImageData, quality?: number): { data: Buffer; width: number; height: number };
}

declare module 'pngjs' {
  export interface PngImage {
    width: number;
    height: number;
    data: Buffer;
  }
  export class PNG {
    static sync: {
      read(buffer: Buffer | Uint8Array): PngImage;
    };
  }
}