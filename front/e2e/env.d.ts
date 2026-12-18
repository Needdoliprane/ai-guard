// Minimal Node.js runtime declarations for Playwright E2E type-checking without adding extra @types packages.
declare namespace NodeJS {
  interface ProcessEnv {
    [key: string]: string | undefined;
  }
}

declare const process: {
  env: NodeJS.ProcessEnv;
  cwd(): string;
};

declare class Buffer extends Uint8Array {
  static alloc(size: number): Buffer;
  static concat(list: readonly Uint8Array[]): Buffer;
  static from(data: Uint8Array | readonly number[] | string, encoding?: "utf8" | "hex" | "base64" | "base64url"): Buffer;
  static byteLength(data: string | Uint8Array, encoding?: "utf8"): number;
  readUInt16BE(offset?: number): number;
  writeUInt16BE(value: number, offset?: number): number;
  indexOf(value: string | number | Uint8Array, byteOffset?: number): number;
  toString(encoding?: "utf8" | "hex" | "base64" | "base64url"): string;
}

declare module "node:crypto" {
  export interface Hash {
    update(data: string | Uint8Array, inputEncoding?: "utf8"): Hash;
    digest(encoding: "hex" | "base64" | "base64url"): string;
  }
  export interface KeyObject {
    export(options: { format: "jwk" }): Record<string, unknown>;
    export(options: { type: "spki" | "pkcs8"; format: "der" | "pem" }): Buffer | string;
  }
  export interface Signer {
    update(data: string | Uint8Array, inputEncoding?: "utf8"): Signer;
    end(): void;
    sign(key: KeyObject, encoding: "base64url" | "base64" | "hex"): string;
  }
  export class X509Certificate {
    constructor(buffer: string | Uint8Array);
    readonly publicKey: {
      export(options: { type: "spki"; format: "der" }): Buffer;
    };
  }
  export function createHash(algorithm: string): Hash;
  export function createHmac(algorithm: string, key: string | Uint8Array): Hash;
  export function createSign(algorithm: string): Signer;
  export function generateKeyPairSync(
    type: "rsa",
    options: { modulusLength: number },
  ): { publicKey: KeyObject; privateKey: KeyObject };
  export function timingSafeEqual(a: Uint8Array, b: Uint8Array): boolean;
  export function randomBytes(size: number): Buffer;
  export function randomUUID(): string;
  const cryptoDefault: {
    X509Certificate: typeof X509Certificate;
    createHash: typeof createHash;
    createHmac: typeof createHmac;
    createSign: typeof createSign;
    generateKeyPairSync: typeof generateKeyPairSync;
    timingSafeEqual: typeof timingSafeEqual;
    randomBytes: typeof randomBytes;
    randomUUID: typeof randomUUID;
  };
  export default cryptoDefault;
}

declare module "node:fs" {
  export function chmodSync(path: string, mode: number): void;
  export function copyFileSync(src: string, dest: string): void;
  export function statSync(path: string): { size: number };
  export function cpSync(src: string, dest: string, options?: { recursive?: boolean }): void;
  export function existsSync(path: string): boolean;
  export function mkdirSync(path: string, options?: { recursive?: boolean; mode?: number }): void;
  export function mkdtempSync(prefix: string): string;
  export function readdirSync(path: string): string[];
  export function readdirSync(path: string, options: { recursive: true }): string[];
  export function readFileSync(path: string, encoding: "utf8"): string;
  export function readFileSync(path: string): Buffer;
  export function rmSync(path: string, options?: { recursive?: boolean; force?: boolean }): void;
  export function writeFileSync(path: string, data: string | Uint8Array, encoding?: "utf8"): void;
}

declare module "node:os" {
  export function homedir(): string;
  export function tmpdir(): string;
}

declare module "node:path" {
  export function join(...paths: string[]): string;
  export function resolve(...paths: string[]): string;
}

declare module "node:child_process" {
  interface ChildStream {
    on(event: "data", listener: (chunk: Buffer | string) => void): void;
  }
  export interface ChildProcess {
    exitCode: number | null;
    stdout?: ChildStream | null;
    stderr?: ChildStream | null;
    kill(signal?: string): boolean;
    once(event: "exit", listener: () => void): this;
  }
  export function spawnSync(
    command: string,
    args: readonly string[],
    options?: {
      encoding?: "utf8";
      input?: string;
      cwd?: string;
      env?: NodeJS.ProcessEnv;
      maxBuffer?: number;
      timeout?: number;
    },
  ): { status: number | null; stdout: string | null; stderr: string | null };
  export function execFileSync(
    file: string,
    args: readonly string[],
    options?: {
      encoding: "utf8";
      input?: string;
      timeout?: number;
      stdio?: string | readonly string[];
      cwd?: string;
      env?: NodeJS.ProcessEnv;
    },
  ): string;
  export function execFileSync(
    file: string,
    args: readonly string[],
    options?: {
      input?: string;
      stdio?: string | readonly string[];
      timeout?: number;
      cwd?: string;
      env?: NodeJS.ProcessEnv;
    },
  ): Buffer;
  export function spawn(
    command: string,
    args: readonly string[],
    options?: { env?: NodeJS.ProcessEnv; stdio?: string | readonly string[] },
  ): ChildProcess;
}

declare module "node:http" {
  export interface IncomingHttpHeaders {
    [header: string]: string | string[] | undefined;
    location?: string;
    "set-cookie"?: string[];
  }
  export interface IncomingMessage {
    statusCode?: number;
    method?: string;
    url?: string;
    headers: IncomingHttpHeaders;
    on(event: "data", listener: (chunk: Buffer) => void): this;
    on(event: "end", listener: () => void): this;
  }
  export interface ServerResponse {
    writeHead(statusCode: number, headers?: Record<string, string | number>): this;
    end(data?: string | Uint8Array): this;
  }
  export interface ClientRequest {
    on(event: "error", listener: (err: Error) => void): this;
    on(event: "timeout", listener: () => void): this;
    destroy(error?: Error): this;
    write(chunk: string): boolean;
    end(): void;
  }
  export interface RequestOptions {
    hostname?: string;
    port?: string | number;
    path?: string;
    method?: string;
    headers?: Record<string, string>;
    timeout?: number;
  }
  export interface DuplexSocket {
    write(data: string | Uint8Array): boolean;
    end(): void;
    destroy(): void;
    on(event: "data", listener: (chunk: Buffer) => void): this;
    on(event: "close" | "error", listener: () => void): this;
  }
  export interface HttpServer {
    once(event: "error", listener: (err: Error) => void): this;
    on(event: "upgrade", listener: (req: IncomingMessage, socket: DuplexSocket) => void): this;
    listen(port: number, host: string, callback?: () => void): this;
    address(): string | { address: string; port: number } | null;
    close(callback?: () => void): this;
  }
  export function request(
    options: RequestOptions,
    callback: (res: IncomingMessage) => void,
  ): ClientRequest;
  export function createServer(
    requestListener: (req: IncomingMessage, res: ServerResponse) => void,
  ): HttpServer;
  const httpDefault: { request: typeof request; createServer: typeof createServer };
  export default httpDefault;
}

declare module "node:https" {
  import type { ClientRequest, IncomingMessage, RequestOptions, ServerResponse } from "node:http";
  export interface HttpsRequestOptions extends RequestOptions {
    ca?: string | Buffer;
    rejectUnauthorized?: boolean;
  }
  export interface HttpsServer {
    once(event: "error", listener: (err: Error) => void): this;
    listen(port: number, host: string, callback?: () => void): this;
    address(): string | { address: string; port: number } | null;
    close(callback?: () => void): this;
  }
  export function request(
    options: HttpsRequestOptions,
    callback: (res: IncomingMessage) => void,
  ): ClientRequest;
  export function createServer(
    options: { key: Buffer | string; cert: Buffer | string },
    requestListener: (req: IncomingMessage, res: ServerResponse) => void,
  ): HttpsServer;
  const httpsDefault: { request: typeof request; createServer: typeof createServer };
  export default httpsDefault;
}
