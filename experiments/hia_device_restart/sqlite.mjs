// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
import {DatabaseSync} from "node:sqlite"
import {closeSync,fsyncSync,lstatSync,openSync,writeSync} from "node:fs"
import {dirname,join} from "node:path"

function need(test,why) {
  if (!test) throw new Error(why)
}

function configure(db) {
  db.exec("PRAGMA busy_timeout=15000")
  db.exec("PRAGMA synchronous=EXTRA")
  need(db.prepare("PRAGMA synchronous").get().synchronous===3,"durability setting")
  need(db.prepare("PRAGMA journal_mode").get().journal_mode==="delete","rollback journal")
}

function create(dir) {
  // Only the test coordinator initializes files. Workers never recreate a
  // missing journal or infer a fresh endpoint from a missing directory.
  for (const name of ["events","queue.sqlite"]) {
    const fd=openSync(join(dir,name),"wx",0o600)
    try { fsyncSync(fd) } finally { closeSync(fd) }
  }
  const db=new DatabaseSync(join(dir,"queue.sqlite"))
  try {
    db.exec("PRAGMA journal_mode=DELETE")
    configure(db)
    db.exec("CREATE TABLE request ("+
      "id INTEGER PRIMARY KEY CHECK(id=1), binding TEXT NOT NULL, "+
      "phase TEXT NOT NULL CHECK(phase IN ('ready','claimed','confirmed')), "+
      "answer TEXT, CHECK((phase='confirmed')=(answer IS NOT NULL))) STRICT")
    db.exec("PRAGMA user_version=1")
  } finally { db.close() }
  for (const path of [dir,dirname(dir)]) {
    const fd=openSync(path,"r")
    try { fsyncSync(fd) } finally { closeSync(fd) }
  }
}

function openStore(dir) {
  const path=join(dir,"queue.sqlite")
  const info=lstatSync(path)
  need(info.isFile() && info.size>0,"existing private database")
  const db=new DatabaseSync(path)
  configure(db)
  need(db.prepare("PRAGMA user_version").get().user_version===1,"store schema")
  const one=db.prepare("SELECT binding,phase,answer FROM request WHERE id=?")
  const insert=db.prepare("INSERT INTO request(id,binding,phase) VALUES(?,?,'ready')")
  const update=db.prepare("UPDATE request SET phase=?,answer=? "+
    "WHERE id=? AND binding=? AND phase=?")
  const tx={
    get:id=>one.get(id)??null,
    insert(id,binding) {
      need(insert.run(id,binding).changes===1,"insert")
    },
    advance(id,binding,phase,next,answer) {
      need(update.run(next,answer,id,binding,phase).changes===1,"claim or completion")
    }
  }
  return {
    tx(fn) {
      db.exec("BEGIN IMMEDIATE")
      try {
        const r=fn(tx)
        db.exec("COMMIT")
        return r
      } catch (error) {
        try { db.exec("ROLLBACK") } catch {}
        throw error
      }
    },
    close() { db.close() }
  }
}

// Test witness only. No decision or recovery operation reads this file.
// D precedes handoff to the local model. M follows evaluation.
function mark(dir,c) {
  need(c==="D" || c==="M","marker")
  const fd=openSync(join(dir,"events"),"a")
  try {
    need(writeSync(fd,c)===1,"write witness")
    fsyncSync(fd)
  } finally { closeSync(fd) }
}

export {create,openStore,mark}
