// Runs calendar-sync.gs in Node with Apps Script stubs. Script timezone: America/Los_Angeles.
// Run: node --test PersonalCalSync/tests/calendar_sync.test.js (result does not depend on the host zone)
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const SCRIPT_TZ = 'America/Los_Angeles';

function formatDate(date, tz, pattern) {
  const p = Object.fromEntries(
    new Intl.DateTimeFormat('en-US', {
      timeZone: tz, hourCycle: 'h23', year: 'numeric', month: '2-digit', day: '2-digit',
      hour: '2-digit', minute: '2-digit', second: '2-digit',
    }).formatToParts(date).map((x) => [x.type, x.value]),
  );
  return pattern
    .replace('yyyy', p.year).replace('MM', p.month).replace('dd', p.day)
    .replace('HH', p.hour).replace('mm', p.minute).replace('ss', p.second)
    .replace(/'/g, '');
}

function loadScript() {
  const ctx = {
    Utilities: { formatDate },
    Session: { getScriptTimeZone: () => SCRIPT_TZ },
    PropertiesService: { getScriptProperties: () => ({ getProperty: () => 'me@example.com' }) },
    Logger: { log: () => {} },
  };
  vm.createContext(ctx);
  vm.runInContext(fs.readFileSync(path.join(__dirname, '..', 'calendar-sync.gs'), 'utf8'), ctx);
  return ctx;
}

const WINDOW_START = new Date('2026-12-01T00:00:00Z');
const WINDOW_END = new Date('2027-06-01T00:00:00Z');

function ics(body) {
  return 'BEGIN:VCALENDAR\nBEGIN:VEVENT\n' + body.join('\n') + '\nEND:VEVENT\nEND:VCALENDAR';
}

// Plain JSON copy: arrays from the vm context fail deepStrictEqual on prototype.
function plain(events) {
  return JSON.parse(JSON.stringify(events));
}

function parse(body) {
  return loadScript().parseICS(ics(body), WINDOW_START, WINDOW_END);
}

test('TZID start is read in its own zone, not the script zone', () => {
  const events = parse([
    'UID:one',
    'DTSTART;TZID=America/New_York:20261217T110000',
    'DTEND;TZID=America/New_York:20261217T113000',
    'SUMMARY:Amit / Simon 1:1',
  ]);
  assert.strictEqual(events.length, 1);
  assert.strictEqual(events[0].start.toISOString(), '2026-12-17T16:00:00.000Z');
  assert.strictEqual(events[0].end.toISOString(), '2026-12-17T16:30:00.000Z');
});

test('UTC and floating times keep their meaning', () => {
  const [utc] = parse(['UID:u', 'DTSTART:20261217T160000Z', 'DTEND:20261217T163000Z']);
  assert.strictEqual(utc.start.toISOString(), '2026-12-17T16:00:00.000Z');
  const [floating] = parse(['UID:f', 'DTSTART:20261217T080000', 'DTEND:20261217T083000']);
  assert.strictEqual(floating.start.toISOString(), '2026-12-17T16:00:00.000Z');
});

test('weekly TZID series keeps its wall time across the other zone DST change', () => {
  // India has no DST; LA springs forward on 2027-03-14. 21:30 in Kolkata stays 16:00Z.
  const events = parse([
    'UID:weekly',
    'DTSTART;TZID=Asia/Kolkata:20270302T213000',
    'DTEND;TZID=Asia/Kolkata:20270302T220000',
    'RRULE:FREQ=WEEKLY;BYDAY=TU;COUNT=3',
  ]);
  assert.deepStrictEqual(
    plain(events.map((e) => e.start.toISOString())),
    ['2027-03-02T16:00:00.000Z', '2027-03-09T16:00:00.000Z', '2027-03-16T16:00:00.000Z'],
  );
});

test('TZID series keeps its own wall time across its own DST change', () => {
  // New York springs forward 2027-03-14: 11:00 ET is 16:00Z before, 15:00Z after.
  const events = parse([
    'UID:daily',
    'DTSTART;TZID=America/New_York:20270313T110000',
    'DTEND;TZID=America/New_York:20270313T113000',
    'RRULE:FREQ=DAILY;COUNT=2',
  ]);
  assert.deepStrictEqual(
    plain(events.map((e) => e.start.toISOString())),
    ['2027-03-13T16:00:00.000Z', '2027-03-14T15:00:00.000Z'],
  );
});

test('TZID EXDATE and RECURRENCE-ID match their instances', () => {
  const text = 'BEGIN:VCALENDAR\n'
    + 'BEGIN:VEVENT\nUID:s\nSUMMARY:Series\n'
    + 'DTSTART;TZID=America/New_York:20261215T110000\nDTEND;TZID=America/New_York:20261215T113000\n'
    + 'RRULE:FREQ=DAILY;COUNT=3\nEXDATE;TZID=America/New_York:20261216T110000\nEND:VEVENT\n'
    + 'BEGIN:VEVENT\nUID:s\nSUMMARY:Moved\nRECURRENCE-ID;TZID=America/New_York:20261217T110000\n'
    + 'DTSTART;TZID=America/New_York:20261217T140000\nDTEND;TZID=America/New_York:20261217T143000\n'
    + 'END:VEVENT\nEND:VCALENDAR';
  const events = loadScript().parseICS(text, WINDOW_START, WINDOW_END);
  assert.deepStrictEqual(
    plain(events.map((e) => [e.title, e.start.toISOString()])),
    [['[P] Series', '2026-12-15T16:00:00.000Z'], ['[P] Moved', '2026-12-17T19:00:00.000Z']],
  );
});

test('all-day events stay on their date', () => {
  const [e] = parse(['UID:a', 'DTSTART;VALUE=DATE:20261217', 'DTEND;VALUE=DATE:20261218']);
  assert.strictEqual(e.isAllDay, true);
  assert.strictEqual(formatDate(e.start, SCRIPT_TZ, 'yyyy-MM-dd'), '2026-12-17');
});
