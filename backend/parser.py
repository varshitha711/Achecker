from solidity_parser import parser

def parse_file(path):
    """Parse Solidity file into AST (abstract syntax tree)."""
    return parser.parse_file(path, loc=True)

def iter_contracts(ast):
    """Yield contract definitions from AST."""
    for child in ast.get('children', []):
        if child.get('type') == 'ContractDefinition':
            yield child

def get_state_vars(contract_node):
    """Extract state variable names."""
    vars = {}
    for item in contract_node.get('subNodes', []) + contract_node.get('nodes', []):
        if item.get('type') == 'StateVariableDeclaration':
            for decl in item.get('variables', []):
                if 'name' in decl:
                    vars[decl['name']] = decl
    return vars

def iter_functions(contract_node):
    """Yield function definitions inside a contract."""
    for item in contract_node.get('subNodes', []) + contract_node.get('nodes', []):
        if item.get('type') == 'FunctionDefinition':
            yield item

def walk_all(node):
    """Recursively walk all AST nodes (dicts and lists)."""
    if isinstance(node, dict):
        yield node
        for v in node.values():
            yield from walk_all(v)
    elif isinstance(node, list):
        for it in node:
            yield from walk_all(it)
