export type SqlParam = string | number | boolean | null;

export interface QueryResult<Row> {
  readonly rows: readonly Row[];
  readonly rowCount: number;
}

export interface DatabaseClient {
  query<Row = Record<string, unknown>>(
    sql: string,
    params?: readonly SqlParam[],
  ): Promise<QueryResult<Row>>;
  execute(sql: string, params?: readonly SqlParam[]): Promise<{ readonly rowCount: number }>;
  transaction<T>(fn: (tx: DatabaseClient) => Promise<T>): Promise<T>;
}

export function assertStaticSql(sql: string): string {
  const trimmed = sql.trim();
  if (trimmed.length === 0) {
    throw new Error("SQL statement must not be empty");
  }
  return trimmed;
}
