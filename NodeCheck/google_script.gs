// Google Apps Script for the camera-alert mailbox.
// Permanently deletes mail older than 30 days. Starred and "saved" mail is kept.
//
// Setup: paste into script.google.com, add the "Gmail API" service (identifier
// "Gmail"), then run Install once. Uninstall stops the daily run. If batchDelete
// reports missing scopes, add https://mail.google.com/ to oauthScopes in
// appsscript.json.

var SEARCH = "older_than:30d -is:starred -label:saved";
var MAX_RUN_MS = 5 * 60 * 1000;  // Apps Script kills a run at 6 minutes

function Install() {
  Uninstall();
  ScriptApp.newTrigger("purgeGmail").timeBased().everyDays(1).atHour(11).nearMinute(40).create();
}

function Uninstall() {
  ScriptApp.getProjectTriggers().forEach(function (t) { ScriptApp.deleteTrigger(t); });
}

function purgeGmail() {
  var start = Date.now();
  var count = 0;
  while (Date.now() - start < MAX_RUN_MS) {
    var found = Gmail.Users.Messages.list("me", { q: SEARCH, maxResults: 500 }).messages || [];
    if (found.length === 0) break;
    Gmail.Users.Messages.batchDelete({ ids: found.map(function (msg) { return msg.id; }) }, "me");
    count += found.length;
    Logger.log("Deleted " + count + " messages so far");
  }
  Logger.log("Deleted " + count + " messages");
}
