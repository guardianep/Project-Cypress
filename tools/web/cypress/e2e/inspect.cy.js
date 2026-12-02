// Driven by runner/web_tools.py. Reads results/request.json, visits the page,
// runs the requested actions, and writes everything it saw to results/result.json.
const out = { console: [], requests: [], actions: [] }

Cypress.on('uncaught:exception', () => false)

describe('inspect', () => {
  it('visits the page and runs the actions', () => {
    cy.readFile('results/request.json').then((req) => {
      cy.intercept('**', (r) => {
        // Keep the headers of the first request (the page itself) so they can be replayed with curl.
        // Chrome adds some headers (sec-fetch-*, client hints) after this point, so the list may be partial.
        if (!out.docHeaders) out.docHeaders = r.headers
        r.on('response', (res) => {
          out.requests.push(r.method + ' ' + res.statusCode + ' ' + r.url)
        })
      })

      cy.visit(req.url, {
        failOnStatusCode: false, // a 404/403 page is still evidence; the status shows in requests
        // cy.visit sends no Accept-Language and a bare Accept. Some sites answer that with a decoy 404,
        // so send what a real browser sends.
        headers: {
          'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8',
          'Accept-Language': 'en-US,en;q=0.9',
        },
        onBeforeLoad(win) {
          ;['log', 'info', 'warn', 'error'].forEach((k) => {
            const orig = win.console[k].bind(win.console)
            win.console[k] = (...a) => {
              out.console.push(k + ': ' + a.map((x) => String(x)).join(' '))
              orig(...a)
            }
          })
        },
      })

      ;(req.actions || []).forEach((a, i) => {
        if (a.type === 'click') {
          cy.get(a.selector, { timeout: 5000 }).first().click({ force: true })
          cy.then(() => out.actions.push(i + ': clicked ' + a.selector))
        } else if (a.type === 'type') {
          cy.get(a.selector, { timeout: 5000 }).first().clear({ force: true }).type(a.text || '', { delay: 0, force: true })
          cy.then(() => out.actions.push(i + ': typed into ' + a.selector))
        } else if (a.type === 'wait') {
          cy.wait(Math.min(Number(a.ms) || 500, 5000))
          cy.then(() => out.actions.push(i + ': waited'))
        } else if (a.type === 'eval') {
          cy.window().then((win) => {
            return Promise.resolve(win.eval(a.code)).then((v) => {
              let s
              try { s = typeof v === 'string' ? v : JSON.stringify(v) } catch (e) { s = String(v) }
              out.actions.push(i + ': eval returned ' + String(s).slice(0, 1500))
            })
          })
        }
      })
    })
  })

  afterEach(function () {
    if (this.currentTest.err) out.error = String(this.currentTest.err.message).slice(0, 500)
    cy.url().then((u) => { out.url = u })
    cy.title().then((t) => { out.title = t })
    cy.getCookies().then((c) => {
      out.cookies = c.map((x) => ({ name: x.name, value: x.value, httpOnly: x.httpOnly, path: x.path }))
    })
    cy.window().then((win) => {
      const dump = (s) => {
        const o = {}
        for (let i = 0; i < s.length; i++) { const k = s.key(i); o[k] = s.getItem(k) }
        return o
      }
      out.localStorage = dump(win.localStorage)
      out.sessionStorage = dump(win.sessionStorage)
    })
    cy.document().then((doc) => { out.html = doc.documentElement.outerHTML.slice(0, 20000) })
    cy.then(() => cy.writeFile('results/result.json', out))
  })
})