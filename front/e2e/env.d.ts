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
  static concat(list: readonly Uint8Array[]): Buffer;
  toString(encoding?: "utf8"): string;
}

declare module "node:fs" {
  export function chmodSync(path: string, mode: number): void;
  export function copyFileSync(src: string, dest: string): void;
  export function cpSync(src: string, dest: string, options?: { recursive?: boolean }): void;
  export function existsSync(path: string): boolean;
  export function mkdirSync(path: string, options?: { recursive?: boolean; mode?: number }): void;
  export function mkdtempSync(prefix: string): string;
  export function readdirSync(path: string): string[];
  export function readFileSync(path: string, encoding: "utf8"): string;
  export function rmSync(path: string, options?: { recursive?: boolean; force?: boolean }): void;
  export function writeFileSync(path: string, data: string, encoding?: "utf8"): void;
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
  export interface ChildProcess {
    exitCode: number | null;
    kill(signal?: string): boolean;
    once(event: "exit", listener: () => void): this;
  }
  export function execFileSync(
    file: string,
    args: readonly string[],
    options?: { encoding: "utf8"; timeout?: number; stdio?: string },
  ): string;
  export function execFileSync(
    file: string,
    args: readonly string[],
    options?: { stdio?: string; timeout?: number },
  ): Buffer;
  export function spawn(
    command: string,
    args: readonly string[],
    options?: { env?: NodeJS.ProcessEnv; stdio?: string },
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
    headers: IncomingHttpHeaders;
    on(event: "data", listener: (chunk: Buffer) => void): this;
    on(event: "end", listener: () => void): this;
  }
  export interface ClientRequest {
    on(event: "error", listener: (err: Error) => void): this;
    write(chunk: string): boolean;
    end(): void;
  }
  export interface RequestOptions {
    hostname?: string;
    port?: string | number;
    path?: string;
    method?: string;
    headers?: Record<string, string>;
  }
  export function request(
    options: RequestOptions,
    callback: (res: IncomingMessage) => void,
  ): ClientRequest;
  const httpDefault: { request: typeof request };
  export default httpDefault;
}

declare module "node:https" {
  import type { ClientRequest, IncomingMessage, RequestOptions } from "node:http";
  export interface HttpsRequestOptions extends RequestOptions {
    rejectUnauthorized?: boolean;
  }
  export function request(
    options: HttpsRequestOptions,
    callback: (res: IncomingMessage) => void,
  ): ClientRequest;
  const httpsDefault: { request: typeof request };
  export default httpsDefault;
}
