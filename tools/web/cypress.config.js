const { defineConfig } = require('cypress')

module.exports = defineConfig({
  projectId: 'bqcsk9',
  video: false,
  screenshotOnRunFailure: false,
  e2e: {
    supportFile: false,
    specPattern: 'cypress/e2e/**/*.cy.js',
    defaultCommandTimeout: 5000,
    pageLoadTimeout: 30000,
    retries: 0,
  },
})