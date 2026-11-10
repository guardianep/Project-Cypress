const { defineConfig } = require('cypress');
module.exports = defineConfig({
  projectId: 'bqcsk9',
  video: false,
  retries: { runMode: 2, openMode: 0 },
  e2e: {
    supportFile: false,
    specPattern: 'cypress/e2e/**/*.cy.js',
    baseUrl: 'https://example.cypress.io'
  }
});
