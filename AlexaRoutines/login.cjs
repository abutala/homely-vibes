// Amazon sign-in for the Alexa client. Usage: node login.cjs <token_file>
// First run: open the printed local URL and sign in to Amazon yourself.
// Later runs refresh the saved cookie without a browser.
const fs = require("fs");
const alexaCookie = require("alexa-cookie2");

const tokenFile = process.argv[2];
if (!tokenFile) {
  console.error("Usage: node login.cjs <token_file>");
  process.exit(2);
}

const options = {
  logger: () => {},
  amazonPage: "amazon.com",
  baseAmazonPage: "amazon.com",
  acceptLanguage: "en-US",
  amazonPageProxyLanguage: "en_US",
  proxyOnly: true,
  setupProxy: true,
  proxyOwnIp: "127.0.0.1",
  proxyListenBind: "127.0.0.1",
  proxyPort: 3456,
  deviceAppName: "homely-vibes AlexaRoutines",
};

function save(result) {
  fs.writeFileSync(tokenFile, JSON.stringify(result, null, 2), { mode: 0o600 });
  console.log(`Saved Alexa cookie to ${tokenFile}`);
}

if (fs.existsSync(tokenFile)) {
  options.formerRegistrationData = JSON.parse(fs.readFileSync(tokenFile, "utf8"));
  alexaCookie.refreshAlexaCookie(options, (err, result) => {
    if (err) {
      console.error(`Refresh failed: ${err}. Delete ${tokenFile} and sign in again.`);
      process.exit(1);
    }
    save(result);
  });
} else {
  alexaCookie.generateAlexaCookie(options, (err, result) => {
    if (result && result.localCookie) {
      save(result);
      alexaCookie.stopProxyServer();
      return;
    }
    if (err) console.log(String(err).replace(/^Error: /, ""));
  });
}
