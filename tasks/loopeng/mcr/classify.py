import re,sys
src=open('MoqtChatRooms.tla').read(); L=src.splitlines()
def in_comment(off):
    # inside (* *) or after \* on the line
    if src.rfind('(*',0,off)>src.rfind('*)',0,off): return True
    ls=src.rfind('\n',0,off)+1
    return '\\*' in src[ls:off]
def first_bullet(off):
    ls=src.rfind('\n',0,off)+1; line_no=src.count('\n',0,off)
    col=off-ls
    if src[ls:off].strip(): return False   # not the leading token
    # previous non-blank line: is there a bullet at the same column?
    j=line_no-1
    while j>=0 and not L[j].strip(): j-=1
    prev=L[j]
    return not (len(prev)>col+1 and prev[col:col+2] in ('/\\','\\/') and not prev[:col].strip())
kinds=sys.argv[2:]
for l in open(sys.argv[1]):
    m=re.match(r'\s*(SURVIVOR|UNVERIFIED)\s+(\S+)',l)
    if not m or m.group(1) not in kinds: continue
    lab=m.group(2); off=int(lab.rsplit('@',1)[1]); ln=src.count('\n',0,off)+1
    c='EQ-comment' if in_comment(off) else 'EQ-first-bullet' if lab.startswith('and->or') and first_bullet(off) else 'ANALYZE'
    print(c, m.group(1), lab, ln, L[ln-1].strip()[:80])
