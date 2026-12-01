const { defineConfig } = require("cypress");

module.exports = defineConfig({
  projectId: 'bqcsk9',
  video: false,
  e2e: {
    specPattern: 'cypress/e2e/**/*.cy.js',
    setupNodeEvents(on, config) {
      // implement node event listeners here
    },
  },
});
