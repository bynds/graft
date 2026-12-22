/** WASI preview 1 error numbers. */
export const Errno = {
  SUCCESS: 0,
  BADF: 8,
  EXIST: 20,
  INVAL: 28,
  IO: 29,
  ISDIR: 31,
  NAMETOOLONG: 37,
  NFILE: 41,
  NOENT: 44,
  NOSPC: 51,
  NOTDIR: 54,
  NOTEMPTY: 55,
  NOTSUP: 58,
  NOTCAPABLE: 76,
} as const;

export type ErrnoValue = (typeof Errno)[keyof typeof Errno];

/** A failed file system operation. */
export class FsError extends Error {
  readonly errno: ErrnoValue;

  constructor(errno: ErrnoValue, message: string) {
    super(message);
    this.name = "FsError";
    this.errno = errno;
  }
}
