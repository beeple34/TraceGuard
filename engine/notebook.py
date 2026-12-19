"""Markdown tables and local block charts and formulas. No remote resources."""
import html,re
from markdown_it import MarkdownIt

def chart(raw):
    pairs=[]
    for line in raw.splitlines()[:50]:
        key,sep,n=line.rpartition('|')
        if not sep or not re.fullmatch(r'\d{1,10}(\.\d{1,6})?',n.strip()):raise ValueError('Chart rows use label | number')
        pairs.append((html.escape(key.strip()),float(n)))
    scale=max([x[1] for x in pairs]+[1])
    return ''.join(f'<p>{k} · {v:g}<br><span style="display:block;width:{100*v/scale:.3f}%;height:12px;background:#269d91"></span></p>' for k,v in pairs)

def formula(raw):
    if len(raw)>600:raise ValueError('Formula too long')
    toks=re.findall(r'\\[a-z]+|\d+(?:\.\d+)?|[a-zA-Z]+|[^\s]',raw)
    def group(level):
        if level>15 or not toks:raise ValueError('Check formula grouping')
        token=toks.pop(0)
        if token=='{':
            inner=''
            while toks and toks[0]!='}':inner+=term(level+1)
            if not toks:raise ValueError('Missing }')
            toks.pop(0)
            return '<mrow>'+inner+'</mrow>'
        if token==r'\frac':return '<mfrac>'+group(level+1)+group(level+1)+'</mfrac>'
        if token==r'\sqrt':return '<msqrt>'+group(level+1)+'</msqrt>'
        tag='mn' if token[0].isdigit() else 'mi' if token.isalpha() else 'mo'
        return '<'+tag+'>'+html.escape(token)+'</'+tag+'>'
    def term(level):
        base=group(level)
        while toks and toks[0] in ('^','_'):
            tag='msup' if toks.pop(0)=='^' else 'msub'
            base='<'+tag+'>'+base+group(level+1)+'</'+tag+'>'
        return base
    inner=''
    while toks:inner+=term(0)
    return '<math display="block"><mrow>'+inner+'</mrow></math>'

def render(text):
    md=MarkdownIt('commonmark',{'html':False}).enable('table').disable(['link','autolink','image'])
    old=md.renderer.rules['fence']
    def block(tokens,idx,opts,env):
        tok=tokens[idx]
        fn={'math':formula,'chart':chart}.get(tok.info.strip())
        if fn:
            try:return fn(tok.content)
            except ValueError as exc:return '<pre>'+html.escape(str(exc)+'\n'+tok.content)+'</pre>'
        return old(tokens,idx,opts,env)
    md.renderer.rules['fence']=block
    return md.render(text)
