// © Nasser Aldin Farag (0xFarag). All rights reserved.
'use strict';

function storeFor(config, sdk = require('@vercel/blob')) {
  const root = 'authzledger/paypal/v1/'+config.mode+'/'+config.merchant+'/';
  const options = () => ({token:config.token,access:'private',abortSignal:AbortSignal.timeout(7000)});
  async function get(key) {
    const path = root+key+'.json';
    const found = await sdk.get(path,{...options(),useCache:false});
    if (found === null) return null;
    if (found.statusCode !== 200 || found.blob?.pathname !== path || !found.stream ||
        !Number.isSafeInteger(found.blob.size) || found.blob.size < 2 || found.blob.size > 8192) {
      await found.stream?.cancel(); throw Error('storage');
    }
    return JSON.parse(await new Response(found.stream).text());
  }
  // If a concurrent writer won, use its immutable record. A failed read is retryable.
  async function first(key, value) {
    const path = root+key+'.json';
    try {
      const saved = await sdk.put(path,JSON.stringify(value),{...options(),addRandomSuffix:false,
        allowOverwrite:false,contentType:'application/json'});
      if (saved.pathname !== path) throw Error('storage');
      return value;
    } catch (err) {
      const prior = await get(key);
      if (!prior) throw err;
      return prior;
    }
  }
  async function bindings(owner) {
    const prefix = root+'licenses/'+owner+'/';
    let cursor, rows=[];
    do {
      const result = await sdk.list({token:config.token,prefix,limit:100,cursor,abortSignal:AbortSignal.timeout(7000)});
      for (const blob of result.blobs) {
        const tail = blob.pathname.slice(prefix.length);
        if (!blob.pathname.startsWith(prefix) || !/^I-[A-Z0-9]{8,30}\.json$/.test(tail)) throw Error('storage');
        rows.push(tail.slice(0,-5));
      }
      cursor = result.hasMore ? result.cursor : null;
      if (result.hasMore && !cursor) throw Error('storage');
    } while (cursor);
    return rows;
  }
  return {get,first,bindings};
}

module.exports = {storeFor};
