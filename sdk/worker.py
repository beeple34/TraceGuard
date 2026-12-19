"""TraceGuard API 1. Single Python expression with a fixed set of built-ins."""
import ast, json, sys

def run(code,report):
    tree=ast.parse(code,mode='eval')
    allowed=(ast.Expression,ast.Dict,ast.List,ast.ListComp,ast.comprehension,ast.Name,ast.Load,ast.Store,
             ast.Constant,ast.Subscript,ast.Compare,ast.Eq,ast.NotEq,ast.In,ast.NotIn,ast.IfExp,ast.Call,ast.Slice)
    functions={'len':len,'str':str,'sorted':sorted,'set':set,'sum':sum}
    nodes=list(ast.walk(tree))
    if len(nodes)>250 or sum(isinstance(x,ast.comprehension) for x in nodes)>2:raise ValueError('Expression too large')
    for n in nodes:
        if type(n) not in allowed:raise ValueError('Unsupported expression '+type(n).__name__)
        if isinstance(n,ast.Call) and (not isinstance(n.func,ast.Name) or n.func.id not in functions):raise ValueError('Function not available')
        if isinstance(n,ast.Name) and n.id.startswith('_'):raise ValueError('Reserved identifier')
    result=eval(compile(tree,'plugin.py','eval'),{'__builtins__':{},'report':report,**functions})
    if not isinstance(result,list) or len(result)>5000:raise ValueError('Expected up to 5000 rows')
    for r in result:
        if type(r)!=dict or set(r)!={'name','info'} or any(type(s)!=str or len(s)>500 for s in r.values()):raise ValueError('Expected name and info strings')
    return result

if __name__=='__main__':
    print(json.dumps(run(*json.load(sys.stdin))))
