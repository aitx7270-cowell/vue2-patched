import { compile } from 'web/compiler/index'
import { parseHTML } from 'compiler/parser/html-parser'

describe('compiler security patches', () => {
  afterEach(() => {
    delete (Object.prototype as any).staticClass
    delete (Object.prototype as any).staticStyle
  })

  it('should ignore Object.prototype.staticClass during codegen', () => {
    ;(Object.prototype as any).staticClass = 'POLLUTED'
    const { render } = compile('<div class="">x</div>')
    expect(render).not.toContain('POLLUTED')
  })

  it('should ignore Object.prototype.staticStyle during codegen', () => {
    ;(Object.prototype as any).staticStyle = 'POLLUTED'
    const { render } = compile('<div style="">x</div>')
    expect(render).not.toContain('POLLUTED')
  })

  it('should still generate own static class and style', () => {
    const { render } = compile('<div class="foo" style="color:red">x</div>')
    expect(render).toContain('staticClass:"foo"')
    expect(render).toContain('staticStyle')
  })

  // #CVE-2024-9506
  it('should not hang on mismatched plaintext end tags', () => {
    const html = `<script>${'<'.repeat(10000)}</textarea>`
    const start = Date.now()
    parseHTML(html, {
      start() {},
      end() {},
      chars() {},
      comment() {}
    })
    expect(Date.now() - start).toBeLessThan(2000)
  })

  it('should not hang on unclosed plaintext elements', () => {
    for (const tag of ['script', 'style', 'textarea']) {
      const html = `<${tag}>${'a'.repeat(100000)}${`</${tag}`.repeat(10000)}`
      const start = Date.now()
      parseHTML(html, { start() {}, end() {}, chars() {}, comment() {} })
      expect(Date.now() - start).toBeLessThan(2000)
    }
  })

  it('should keep plaintext end tag matching behavior', () => {
    const chars: string[] = []
    const ends: string[] = []
    parseHTML('<textarea>a</b></TEXTAREA foo>c<script>d</script x</script>', {
      start() {},
      end(tag) {
        ends.push(tag)
      },
      chars(text) {
        chars.push(text)
      },
      comment() {}
    })
    expect(chars).toEqual(['a</b>', 'c', 'd'])
    expect(ends).toEqual(['textarea', 'script'])
  })
})
