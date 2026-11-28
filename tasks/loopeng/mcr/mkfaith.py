# Regenerate MoqtChatRooms.faithfulness-input.md from the spec (comments stripped) and every cfg.
import re, glob
s = open('MoqtChatRooms.tla').read()
s = re.sub(r'\(\*.*?\*\)', '', s, flags=re.S)
out, blank = [], False
for l in s.splitlines():
    l = re.sub(r'\\\*.*$', '', l).rstrip()
    if not l and blank:
        continue
    blank = not l
    out.append(l)
cfgs = sorted(glob.glob('MoqtChatRooms*.cfg'))
def cfg_text(c):   # the cfg without its \* comments (they state conclusions the reader must reach alone)
    return "\n".join(l for l in (re.sub(r'\\\*.*$', '', x).rstrip() for x in open(c).read().splitlines()) if l)
doc = ["# MoqtChatRooms: formal text for the read-back check (round 6)", "",
       "Below is the complete module text with comments removed (constants, ASSUMEs, initial state,",
       "every action of Next, invariants, action properties, temporal properties, the fairness",
       "conditions in Spec / LiveSpec, and every operator they reference), followed by EVERY",
       f"configuration file the checks use ({len(cfgs)}), also with comments removed. Restate in plain language",
       "what each definition asserts or does, including what each guard requires, and which configuration",
       "exercises it.",
       "", "```tla"] + out + ["```", "", "## Configurations", ""]
for c in cfgs:
    doc += [f"### {c}", "", "```", cfg_text(c), "```", ""]
# no prose after the cfgs: facts about how the cfgs are used are for the reader to work out (round 6 review C1)
open('MoqtChatRooms.faithfulness-input.md', 'w').write("\n".join(doc) + "\n")
print(len(cfgs), len(out))
