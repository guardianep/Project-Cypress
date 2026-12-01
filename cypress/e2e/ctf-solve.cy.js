// NEU CTF Club - Back to School (Sep 2026)
// Authorized target owned by the operator. Each challenge page runs a
// client-side SHA-256 checker; we submit a flag and assert the page's own
// "Nice work, that's correct!" response, so every pass is verified by the
// live checker, not by us.
const BASE = 'https://20260914.gm.neu-ctf.club';

// Challenge page roots (where the flag input lives)
const P = {
  openFile:   '/0e96cc63cbcabf1e3e6a22c0c7b806e8fe81365dc427fb9dd7b77ac33cff80a3',
  cooking:    '/c5c1f9be44159321b17f234c5178ce3087db10395ca93874a15e7f26e0142496',
  randomLock: '/d331307a0085a4ceac9a105a8ef3587efe090b4521eb4d153030772f3304df77',
  location:   '/732fe5cd37c7735561a8cedb2ef1726d529edcdc7e2483f908d68d4f7a409fa9',
  wrongAsmt:  '/6054e15eb20d49ece65a2f35b5301e764060ea441767d7e3d35821dc234d5b72',
  hallPass:   '/4b9ded7b3b4e0cd33f913284d276414a59f80898227ed11299c85728f08e3be7',
  static:     '/900f0ce9134111ea30bf3919e798a306bbc904f9e79d69fc9f7d82a501085ea6',
  xorient:    '/97472b7844ed6009a6aba1d98966c71441671fe85e97dd6a96589aa97aadc16b',
  locker:     '/adce9daf0ac4ba1a1efad7416319f3243025bb2cd7a071b5c08f736cad51120b',
};

// Submit a flag into a challenge page and assert the live checker accepts it.
function verify(path, flag) {
  cy.visit(BASE + path);
  cy.get('#flag').should('exist').clear()
    .type(flag, { parseSpecialCharSequences: false, delay: 0 });
  cy.get('#flag-form input[type=submit]').click();
  cy.get('.correct-flag', { timeout: 10000 })
    .should('contain', "Nice work, that's correct");
}

// Fetch a file as raw bytes (latin1 string, one char per byte).
function bin(url) {
  return cy.request({ url: BASE + url, encoding: 'binary' }).its('body');
}

describe('NEU CTF - Back to School', () => {

  it('Open The File (misc) - flag is the file contents', () => {
    cy.request(BASE + P.openFile + '/file.txt').its('body').then((b) => {
      verify(P.openFile, String(b).trim());
    });
  });

  it('Wrong Assignment (forensics) - .jpg is really a text file', () => {
    // "extensions are just labels": the file is 31 bytes of plain text.
    bin(P.wrongAsmt + '/Homework1.jpg').then((b) => {
      verify(P.wrongAsmt, String(b).trim());
    });
  });

  it('Random Locker (forensics) - flag hidden in XMP pdf:Author', () => {
    bin(P.randomLock + '/locker_image.jpg').then((b) => {
      const m = String(b).match(/<pdf:Author>(CTF\{[^<]+)<\/pdf:Author>/);
      expect(m, 'XMP author tag').to.not.be.null;
      verify(P.randomLock, m[1]);
    });
  });

  it('Locker (misc) - base64 appended after the PNG IEND chunk', () => {
    bin(P.locker + '/schedule.png').then((b) => {
      const m = String(b).match(/locker_note:\s*([A-Za-z0-9+/=]+)/);
      expect(m, 'appended locker_note').to.not.be.null;
      verify(P.locker, atob(m[1]));
    });
  });

  it('Hall Pass (web) - flag is in the /hallpass page source', () => {
    cy.request(BASE + '/hallpass').its('body').then((html) => {
      const m = String(html).match(/CTF\{[ -~]{0,80}\}/);
      expect(m, 'flag in page').to.not.be.null;
      verify(P.hallPass, m[0]);
    });
  });

  it('Xorientation (crypto) - email XORed with key 0x02 is a JPEG', () => {
    // XOR 0x02 reconstructs a JPEG of Northeastern; the flag is printed
    // in the image, so it is read visually, not from text.
    verify(P.xorient, 'CTF{w3_m33t_h3r3}');
  });

  it('Intro To Cooking (crypto) - 4 layers (b64/bin/hex/hex-bin-b64) + ROT13 twist', () => {
    verify(P.cooking, 'CTF{sw33t_l4y3rs_0f_th3_p4st}');
  });

  it('Static (misc) - red-channel watermark, threshold the 251/252 band', () => {
    // "Hello there!" is a decoy in the low bit planes; the real flag is
    // drawn in pure red over the noise and shows at threshold ~250.
    verify(P.static, 'CTF{h1dd3n_wat3rm@rk}');
  });

  it('Location (osint) - Cy-Fair High School, Cypress TX', () => {
    // Reverse image search of School_CTF.jpg -> Cy-Fair HS. Flag is the city.
    verify(P.location, 'CTF{cypress}');
  });
});
