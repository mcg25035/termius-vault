const test = require('node:test');
const assert = require('node:assert');
const v8 = require('v8');
const { deserializeIdbValue } = require('../termius-model');

const entity = { id: 7, local_id: 3, ssh_config: { local_id: 5 }, identity: { local_id: 9 } };
const payload = v8.serialize(entity);
const idbPrefix = Buffer.from('dbae01', 'hex'); // Chromium IDB value header (varint)

test('reads a value with the older Blink envelope', () => {
  const rec = Buffer.concat([idbPrefix, Buffer.from('ff14', 'hex'), payload]);
  assert.deepStrictEqual(deserializeIdbValue(rec), entity);
});

test('reads a Blink v21 value (trailer block) written with a newer V8 wire format', () => {
  const newer = Buffer.from(payload);
  newer[1] = payload[1] + 1; // e.g. format 16 from Termius' Electron vs 15 in this Node
  const rec = Buffer.concat([idbPrefix, Buffer.from('ff15fe', 'hex'), Buffer.alloc(12), newer]);
  assert.deepStrictEqual(deserializeIdbValue(rec), entity);
});

test('returns null for values that are not V8-serialized objects', () => {
  assert.strictEqual(deserializeIdbValue(Buffer.from('not v8 data at all')), null);
  assert.strictEqual(deserializeIdbValue(Buffer.alloc(0)), null);
  assert.strictEqual(deserializeIdbValue(null), null);
});
