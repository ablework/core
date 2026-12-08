const db = {
  query(statement) {
    return Promise.resolve(statement);
  },
};

export function runQuery(value) {
  return db.query(`SELECT * FROM users WHERE id = ${value}`);
}
