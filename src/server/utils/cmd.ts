import childProcess from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

import { createDebug } from 'obug';

import { readRegionalObservation } from '../routing/regionalObservationScope';

const CMD_DEBUG = createDebug('CMD');

type CommandOptions = {
  maxOutputBytes?: number;
  input?: string;
  log?: boolean | string;
  signal?: AbortSignal;
};

function formatCommand(executable: string, args: readonly string[]) {
  return [executable, ...args]
    .map((value) =>
      /^[A-Za-z0-9_./:=+-]+$/.test(value)
        ? value
        : JSON.stringify(value.replaceAll('\n', '\\n'))
    )
    .join(' ');
}

/** Execute one binary with an argument vector. Shell parsing is never used. */
export function execFile(
  executable: string,
  args: readonly string[] = [],
  { input, log = true, maxOutputBytes, signal }: CommandOptions = {}
) {
  if (typeof log === 'string') {
    CMD_DEBUG(`$ ${log}`);
  } else if (log) {
    CMD_DEBUG(`$ ${formatCommand(executable, args)}`);
  }

  if (process.platform !== 'linux') {
    return Promise.resolve('');
  }
  if (input === undefined && !signal) {
    const read = readRegionalObservation(executable, args, maxOutputBytes);
    if (read) return read;
  }

  return new Promise<string>((resolve, reject) => {
    const child = childProcess.spawn(executable, [...args], {
      shell: false,
      stdio: ['pipe', 'pipe', 'pipe'],
      signal,
    });
    const stdout: Buffer[] = [];
    const stderr: Buffer[] = [];

    let bytes = 0;
    let overflow = false;
    function collect(chunks: Buffer[], chunk: Buffer) {
      if (overflow) return;
      bytes += chunk.length;
      if (maxOutputBytes !== undefined && bytes > maxOutputBytes) {
        overflow = true;
        child.kill('SIGKILL');
        return;
      }
      chunks.push(chunk);
    }
    child.stdout.on('data', (chunk: Buffer) => collect(stdout, chunk));
    child.stderr.on('data', (chunk: Buffer) => collect(stderr, chunk));
    child.stdin.once('error', (error: NodeJS.ErrnoException) => {
      if (error.code !== 'EPIPE' && !overflow) reject(error);
    });
    child.once('error', reject);
    child.once('close', (code, signal) => {
      if (overflow) {
        reject(new Error('Command exceeded its observation budget'));
        return;
      }
      if (code === 0) {
        resolve(Buffer.concat(stdout).toString().trim());
        return;
      }

      const detail = Buffer.concat(stderr).toString().trim();
      const reason = signal ? `signal ${signal}` : `exit code ${code}`;
      reject(
        new Error(
          `${executable} failed with ${reason}${detail ? `: ${detail}` : ''}`
        )
      );
    });

    if (input !== undefined) {
      child.stdin.end(input);
    } else {
      child.stdin.end();
    }
  });
}

/**
 * Provide command input through a private, single-use file for tools that
 * require a filename and cannot safely reopen a pipe such as /dev/stdin.
 */
export async function withSecureInputFile<T>(
  input: string,
  callback: (inputPath: string) => Promise<T>
) {
  const directory = await fs.mkdtemp(
    path.join(os.tmpdir(), 'wg-easy-command-input-')
  );
  const inputPath = path.join(directory, 'input');

  try {
    await fs.chmod(directory, 0o700);
    await fs.writeFile(inputPath, input, {
      encoding: 'utf8',
      flag: 'wx',
      mode: 0o600,
    });
    return await callback(inputPath);
  } finally {
    await fs.rm(directory, { force: true, recursive: true });
  }
}

export const commandTestExports = { formatCommand };
