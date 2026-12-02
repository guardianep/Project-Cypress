const { defineConfig } = require('cypress')

module.exports = defineConfig({
  projectId: 'bqcsk9',
  video: false,
  // Some sites answer the default "Cypress/... Electron/..." user agent with a decoy 404.
  // Send an ordinary Chrome string so cypress_inspect sees the same page a visitor would.
  userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
  screenshotOnRunFailure: false,
  e2e: {
    supportFile: false,
    specPattern: 'cypress/e2e/**/*.cy.js',
    defaultCommandTimeout: 5000,
    pageLoadTimeout: 30000,
    retries: 0,
  },
})