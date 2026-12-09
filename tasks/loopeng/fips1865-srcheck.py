import re,sys
t=open(sys.argv[1]).read()
led=t.split('## 台帳')[1].split('## トレーサビリティ')[0]
mat=t.split('## トレーサビリティ')[1].split('## 機械検査')[0]
S=[int(x) for x in re.findall(r'^- \[x\] S-(\d{3})',led,re.M)]
open_=re.findall(r'^- \[ \] S-',led,re.M)
R=[int(x) for x in re.findall(r'→ R-(\d{3})',led)]
def gaps(v): return sorted(set(range(1,max(v)+1))-set(v))
dup=lambda v: sorted({x for x in v if v.count(x)>1})
mS=[int(x) for x in re.findall(r'^\| S-(\d{3})',mat,re.M)]
mR=[int(x) for x in re.findall(r'R-(\d{3})',mat)]
print(f"S: {len(S)} checked, {len(open_)} open, max S-{max(S):03d}, gaps {gaps(S)}, dup {dup(S)}")
print(f"R: {len(R)}, max R-{max(R):03d}, gaps {gaps(R)}, dup {dup(R)}")
print(f"matrix rows: {len(mS)}, S missing from matrix {sorted(set(S)-set(mS))}, R missing from matrix {sorted(set(R)-set(mR))}")
