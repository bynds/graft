/** An SQLite database in a volume. */
import { GraftError, type Reply, type RequestHead, type Volume } from "./types.ts";
import { decodeRows, encodeValues, type SqlParameter, type SqlValue } from "./values.ts";

/** What a statement did. */
export interface SqlResult {
  /** The names of the columns, empty if it returns no rows. */
  columns: string[];
  /** The rows, with a value for each column. */
  rows: SqlValue[][];
  /** How many rows it inserted, updated or deleted. */
  changes: number;
  /** The rowid of the last row that this connection inserted. */
  lastInsertRowid: number | bigint;
  /** Whether a transaction is open afterwards. */
  inTransaction: boolean;
}

/** Values for `?` by position, or for `:name`, `@name` and `$name` by name. */
export type SqlParameters = readonly SqlParameter[] | Readonly<Record<string, SqlParameter>>;

export interface SqlOptions {
  /**
   * How long it may take, in ms. Without it, a query can run forever, and in
   * WebKit nothing can stop it then but closing the browser.
   */
  timeout?: number;
}

interface Outcome {
  columns: string[];
  rows: number;
  changes: number;
  lastInsertRowid: string;
  inTransaction: boolean;
}

/**
 * A connection. `Graft.openDatabase` opens one.
 *
 * Commits are on disk when a method returns, and are pushed only when asked
 * for. If the store fails, for lack of space for example, all connections are
 * closed, their transactions are rolled back, and every method throws a
 * `GraftError` with the code `closed`.
 */
export class Database {
  /** The volume that the database is stored in, to push and pull it. */
  readonly volume: Volume;
  readonly #db: number;
  readonly #request: (head: RequestHead, payload?: Uint8Array) => Promise<Reply>;

  /** @internal */
  constructor(
    db: number,
    volume: Volume,
    request: (head: RequestHead, payload?: Uint8Array) => Promise<Reply>,
  ) {
    this.#db = db;
    this.volume = volume;
    this.#request = request;
  }

  /** Runs one statement and returns its rows. */
  async query(
    sql: string,
    parameters: SqlParameters = [],
    options: SqlOptions = {},
  ): Promise<SqlResult> {
    const positional = Array.isArray(parameters);
    const values = positional ? parameters : Object.values(parameters);
    const names = positional ? [] : Object.keys(parameters);
    // `single`: a second statement would be dropped without a word.
    const head = { op: "sql", db: this.#db, sql, names, single: true, ...options };
    const { value, payload } = await this.#request(head, encodeValues(values));
    const { columns, rows, changes, lastInsertRowid, inTransaction } = value as Outcome;
    return {
      columns,
      rows: decodeRows(payload, rows, columns.length),
      changes,
      lastInsertRowid: toNumber(lastInsertRowid),
      inTransaction,
    };
  }

  /**
   * Runs all statements of a script and drops their rows. If one fails, those
   * before it stay, unless they are in the same transaction.
   */
  async exec(sql: string, options: SqlOptions = {}): Promise<{ inTransaction: boolean }> {
    const { value } = await this.#request({ op: "script", db: this.#db, sql, ...options });
    return { inTransaction: (value as Outcome).inTransaction };
  }

  /** Pushes the commits of the database. */
  async push(): Promise<void> {
    await this.#request({ op: "push", vid: this.volume.vid });
  }

  /** Fetches and applies the commits of the remote. */
  async pull(): Promise<void> {
    await this.#request({ op: "pull", vid: this.volume.vid });
  }

  /** Closes the connection. An open transaction is rolled back. */
  async close(): Promise<void> {
    try {
      await this.#request({ op: "database-close", db: this.#db });
    } catch (error) {
      if (!(error instanceof GraftError) || error.code !== "closed") throw error;
    }
  }
}

function toNumber(text: string): number | bigint {
  const number = Number(text);
  return Number.isSafeInteger(number) ? number : BigInt(text);
}
