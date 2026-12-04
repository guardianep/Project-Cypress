const AUTHORIZED_HOSTS = [
  'https://20260914.gm.neu-ctf.club',
  'https://noife.com/piqwmVPX5MO/ykCBIUvkpaKzGEnKc10D48095c?QC=1796183688392#31796184271407',   // add new sites here
];

describe('Authorized CTF homepage compatibility', () => {
  AUTHORIZED_HOSTS.forEach((origin) => {
    it(`loads the authorized homepage and renders a document: ${origin}`, () => {
      cy.intercept('GET', `${origin}/`).as('homepage');
      cy.visit(`${origin}/`);
      cy.wait('@homepage').then(({ response }) => {
        expect(response, 'homepage response').to.exist;
        expect(response.statusCode, 'homepage HTTP status').to.be.within(200, 299);
      });
      cy.location('origin').should('equal', origin);
      cy.get('body').should('be.visible');
      cy.get('body').children().should('have.length.greaterThan', 0);
    });
  });
});
