import assert from "node:assert/strict";
import { test } from "node:test";
import { parseRfc3339Nanoseconds as instant } from "../src/summary-model.ts";
import { parseJournalTrends } from "../src/journal-trends-model.ts";
import { summaryFrame } from "./r2-view-harness.mjs";

test("calendar instants across half-hour offsets, the epoch and leap centuries", () => {
  for (const iso of [
    "1969-12-31T23:59:59.999999999Z", "1970-01-01T05:44:59.999999999+05:45",
    "1969-12-31T20:29:59.999999999-03:30",
  ]) assert.equal(instant(iso),-1n);
  assert.equal(instant("2000-02-29T00:00:00.1Z"),951782400100000000n);
  assert.equal(instant("2004-02-29T00:00:00Z")+86400000000000n,instant("2004-03-01T00:00:00Z"));
  for (const day of ["1900-02-29","2100-02-29","2027-00-01","2027-13-01","2026-01-00","2028-04-31"]) {
    assert.equal(instant(day+"T00:00:00Z"),null,day);
  }
  for(const time of ["24:00:00Z","00:60:00Z","00:00:61Z","17:00:00+24:00","17:00:00-03:60",
    "12:01:02.1234567890Z","12:01:02","12:01:02."+"7".repeat(46)+"Z"]) {
    assert.equal(instant("2026-03-01T"+time),null,time);
  }
  for(const input of [null,undefined,1234])assert.equal(instant(input),null);
});

test("Journal calendar buckets preserve the nanosecond across offset and month changes", () => {
  const end=Date.UTC(2028,2,1,0,30);
  function time(ms,west) {
    const prefix=new Date(ms+(west?-210:345)*60000).toISOString().slice(0,19);
    return prefix+".000000001"+(west?"-03:30":"+05:45");
  }
  for(const [window,length,minutes] of [["1h",12,5],["6h",12,30],["24h",24,60],["7d",7,1440]]) {
    const step=minutes*60000, at=time(end,false);
    const buckets=Array.from({length},(_,i)=>({
      start_at:time(end-step*(length-i),true),end_at:time(end-step*(length-i-1),false),
      coverage:"complete",counts:{allow:i,deny:0,review:0,unspecified:0},
    }));
    const response={...summaryFrame(at),time_basis:"received_at_utc",window,buckets};
    const parsed=parseJournalTrends(response,window);
    assert.deepEqual(parsed.buckets,buckets);
    assert.equal(instant(parsed.buckets[0].start_at),BigInt(end-step*length)*1000000n+1n);
    const shifted=structuredClone(response);
    shifted.buckets.at(-1).end_at=at.replace(".000000001",".000000002");
    assert.throws(()=>parseJournalTrends(shifted,window));
  }
});
