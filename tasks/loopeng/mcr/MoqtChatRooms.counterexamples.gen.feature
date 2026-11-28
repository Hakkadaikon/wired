# G01 (Error: Invariant RoomIdsUnique is violated.)
Feature: design counterexample (auto-generated from TLC trace)

  Scenario: G01 counterexample trace
    Given rinst = <<"nos", "nos">>
    And epoch = 0
    And shost = (s1 :> "nohost" @@ s2 :> "nohost")
    And endedI = {}
    And hend = <<0, 0>>
    And fresh = [tA1 |-> TRUE, tXA |-> TRUE, tP |-> TRUE, tH |-> TRUE]
    And sst = (s1 :> "idle" @@ s2 :> "idle")
    And pend = {}
    And why = <<"none", "none">>
    And stok = (s1 :> "notok" @@ s2 :> "notok")
    And vage = <<0, 0>>
    And sroom = (s1 :> 0 @@ s2 :> 0)
    And sreason = (s1 :> "" @@ s2 :> "")
    And empty = <<-1, -1>>
    And accN = [tA1 |-> 0, tXA |-> 0, tP |-> 0, tH |-> 0]
    And rtok = <<"notok", "notok">>
    And alone = <<-1, -1>>
    And rst = <<"free", "free">>
    And openMax = <<0, 0>>
    And claim = <<<<"nos", "nos">>, <<"nos", "nos">>>>
    And born = <<0, 0>>
    And freeN = (s1 :> 0 @@ s2 :> 0)
    And spid = (s1 :> 0 @@ s2 :> 0)
    And admitted = {}
    And mem = <<{}, {}>>
    And seen = <<0, 0>>
    And cache = {}
    And age = <<0, 0>>
    When Create(s1,"tA1")
    Then rinst becomes <<s1, "nos">>
    And shost becomes (s1 :> "p1" @@ s2 :> "nohost")
    And sst becomes (s1 :> "member" @@ s2 :> "idle")
    And pend becomes {[slot |-> 1, inst |-> s1, tok |-> "tA1"]}
    And stok becomes (s1 :> "tA1" @@ s2 :> "notok")
    And sroom becomes (s1 :> 1 @@ s2 :> 0)
    And accN becomes [tA1 |-> 1, tXA |-> 0, tP |-> 0, tH |-> 0]
    And rtok becomes <<"tA1", "notok">>
    And alone becomes <<0, -1>>
    And rst becomes <<"verifying", "free">>
    And admitted becomes {"tA1"}
    And mem becomes <<{s1}, {}>>
    And cache becomes {"tA1"}
    When Next
    Then endedI becomes {s1}
    And pend becomes {}
    And why becomes <<"nip05", "none">>
    And rst becomes <<"ending", "free">>
    When Create(s2,"tXA")
    Then rinst becomes <<s1, s2>>
    And shost becomes (s1 :> "p1" @@ s2 :> "pX")
    And sst becomes (s1 :> "member" @@ s2 :> "member")
    And pend becomes {[slot |-> 2, inst |-> s2, tok |-> "tXA"]}
    And stok becomes (s1 :> "tA1" @@ s2 :> "tXA")
    And sroom becomes (s1 :> 1 @@ s2 :> 2)
    And accN becomes [tA1 |-> 1, tXA |-> 1, tP |-> 0, tH |-> 0]
    And rtok becomes <<"tA1", "tXA">>
    And alone becomes <<0, 0>>
    And rst becomes <<"ending", "verifying">>
    And admitted becomes {"tA1", "tXA"}
    And mem becomes <<{s1}, {s2}>>
    And cache becomes {"tA1", "tXA"}
# G02 (Error: Invariant MemberConsistent is violated.)
Feature: design counterexample (auto-generated from TLC trace)

  Scenario: G02 counterexample trace
    Given rinst = <<"nos", "nos">>
    And epoch = 0
    And shost = (s1 :> "nohost" @@ s2 :> "nohost")
    And endedI = {}
    And hend = <<0, 0>>
    And fresh = [tA1 |-> TRUE, tXA |-> TRUE, tP |-> TRUE, tH |-> TRUE]
    And sst = (s1 :> "idle" @@ s2 :> "idle")
    And pend = {}
    And why = <<"none", "none">>
    And stok = (s1 :> "notok" @@ s2 :> "notok")
    And vage = <<0, 0>>
    And sroom = (s1 :> 0 @@ s2 :> 0)
    And sreason = (s1 :> "" @@ s2 :> "")
    And empty = <<-1, -1>>
    And accN = [tA1 |-> 0, tXA |-> 0, tP |-> 0, tH |-> 0]
    And rtok = <<"notok", "notok">>
    And alone = <<-1, -1>>
    And rst = <<"free", "free">>
    And openMax = <<0, 0>>
    And claim = <<<<"nos", "nos">>, <<"nos", "nos">>>>
    And born = <<0, 0>>
    And freeN = (s1 :> 0 @@ s2 :> 0)
    And spid = (s1 :> 0 @@ s2 :> 0)
    And admitted = {}
    And mem = <<{}, {}>>
    And seen = <<0, 0>>
    And cache = {}
    And age = <<0, 0>>
    When Create(s1,"tXA")
    Then rinst becomes <<s1, "nos">>
    And shost becomes (s1 :> "pX" @@ s2 :> "nohost")
    And sst becomes (s1 :> "member" @@ s2 :> "idle")
    And pend becomes {[slot |-> 1, inst |-> s1, tok |-> "tXA"]}
    And stok becomes (s1 :> "tXA" @@ s2 :> "notok")
    And sroom becomes (s1 :> 1 @@ s2 :> 0)
    And accN becomes [tA1 |-> 0, tXA |-> 1, tP |-> 0, tH |-> 0]
    And rtok becomes <<"tXA", "notok">>
    And alone becomes <<0, -1>>
    And rst becomes <<"verifying", "free">>
    And admitted becomes {"tXA"}
    And mem becomes <<{s1}, {}>>
    And cache becomes {"tXA"}
    When Create(s2,"tP")
    Then rinst becomes <<s2, "nos">>
    And shost becomes (s1 :> "pX" @@ s2 :> "p1")
    And sst becomes (s1 :> "member" @@ s2 :> "member")
    And pend becomes { [slot |-> 1, inst |-> s1, tok |-> "tXA"],
    And stok becomes (s1 :> "tXA" @@ s2 :> "tP")
    And sroom becomes (s1 :> 1 @@ s2 :> 1)
    And accN becomes [tA1 |-> 0, tXA |-> 1, tP |-> 1, tH |-> 0]
    And rtok becomes <<"tP", "notok">>
    And admitted becomes {"tXA", "tP"}
    And mem becomes <<{s2}, {}>>
    And cache becomes {"tXA", "tP"}
# G03 (Error: Invariant OnePerHostAndDomain is violated.)
Feature: design counterexample (auto-generated from TLC trace)

  Scenario: G03 counterexample trace
    Given rinst = <<"nos", "nos">>
    And epoch = 0
    And shost = (s1 :> "nohost" @@ s2 :> "nohost")
    And endedI = {}
    And hend = <<0, 0>>
    And fresh = [tA1 |-> TRUE, tXA |-> TRUE, tP |-> TRUE, tH |-> TRUE]
    And sst = (s1 :> "idle" @@ s2 :> "idle")
    And pend = {}
    And why = <<"none", "none">>
    And stok = (s1 :> "notok" @@ s2 :> "notok")
    And vage = <<0, 0>>
    And sroom = (s1 :> 0 @@ s2 :> 0)
    And sreason = (s1 :> "" @@ s2 :> "")
    And empty = <<-1, -1>>
    And accN = [tA1 |-> 0, tXA |-> 0, tP |-> 0, tH |-> 0]
    And rtok = <<"notok", "notok">>
    And alone = <<-1, -1>>
    And rst = <<"free", "free">>
    And openMax = <<0, 0>>
    And claim = <<<<"nos", "nos">>, <<"nos", "nos">>>>
    And born = <<0, 0>>
    And freeN = (s1 :> 0 @@ s2 :> 0)
    And spid = (s1 :> 0 @@ s2 :> 0)
    And admitted = {}
    And mem = <<{}, {}>>
    And seen = <<0, 0>>
    And cache = {}
    And age = <<0, 0>>
    When Create(s1,"tA1")
    Then rinst becomes <<s1, "nos">>
    And shost becomes (s1 :> "p1" @@ s2 :> "nohost")
    And sst becomes (s1 :> "member" @@ s2 :> "idle")
    And pend becomes {[slot |-> 1, inst |-> s1, tok |-> "tA1"]}
    And stok becomes (s1 :> "tA1" @@ s2 :> "notok")
    And sroom becomes (s1 :> 1 @@ s2 :> 0)
    And accN becomes [tA1 |-> 1, tXA |-> 0, tP |-> 0, tH |-> 0]
    And rtok becomes <<"tA1", "notok">>
    And alone becomes <<0, -1>>
    And rst becomes <<"verifying", "free">>
    And admitted becomes {"tA1"}
    And mem becomes <<{s1}, {}>>
    And cache becomes {"tA1"}
    When Create(s2,"tP")
    Then rinst becomes <<s1, s2>>
    And shost becomes (s1 :> "p1" @@ s2 :> "p1")
    And sst becomes (s1 :> "member" @@ s2 :> "member")
    And pend becomes { [slot |-> 1, inst |-> s1, tok |-> "tA1"],
    And stok becomes (s1 :> "tA1" @@ s2 :> "tP")
    And sroom becomes (s1 :> 1 @@ s2 :> 2)
    And accN becomes [tA1 |-> 1, tXA |-> 0, tP |-> 1, tH |-> 0]
    And rtok becomes <<"tA1", "tP">>
    And alone becomes <<0, 0>>
    And rst becomes <<"verifying", "verifying">>
    And admitted becomes {"tA1", "tP"}
    And mem becomes <<{s1}, {s2}>>
    And cache becomes {"tA1", "tP"}
# G04 (Error: Invariant OnePerHostAndDomain is violated.)
Feature: design counterexample (auto-generated from TLC trace)

  Scenario: G04 counterexample trace
    Given rinst = <<"nos", "nos">>
    And epoch = 0
    And shost = (s1 :> "nohost" @@ s2 :> "nohost")
    And endedI = {}
    And hend = <<0, 0>>
    And fresh = [tA1 |-> TRUE, tXA |-> TRUE, tP |-> TRUE, tH |-> TRUE]
    And sst = (s1 :> "idle" @@ s2 :> "idle")
    And pend = {}
    And why = <<"none", "none">>
    And stok = (s1 :> "notok" @@ s2 :> "notok")
    And vage = <<0, 0>>
    And sroom = (s1 :> 0 @@ s2 :> 0)
    And sreason = (s1 :> "" @@ s2 :> "")
    And empty = <<-1, -1>>
    And accN = [tA1 |-> 0, tXA |-> 0, tP |-> 0, tH |-> 0]
    And rtok = <<"notok", "notok">>
    And alone = <<-1, -1>>
    And rst = <<"free", "free">>
    And openMax = <<0, 0>>
    And claim = <<<<"nos", "nos">>, <<"nos", "nos">>>>
    And born = <<0, 0>>
    And freeN = (s1 :> 0 @@ s2 :> 0)
    And spid = (s1 :> 0 @@ s2 :> 0)
    And admitted = {}
    And mem = <<{}, {}>>
    And seen = <<0, 0>>
    And cache = {}
    And age = <<0, 0>>
    When Create(s1,"tA1")
    Then rinst becomes <<s1, "nos">>
    And shost becomes (s1 :> "p1" @@ s2 :> "nohost")
    And sst becomes (s1 :> "member" @@ s2 :> "idle")
    And pend becomes {[slot |-> 1, inst |-> s1, tok |-> "tA1"]}
    And stok becomes (s1 :> "tA1" @@ s2 :> "notok")
    And sroom becomes (s1 :> 1 @@ s2 :> 0)
    And accN becomes [tA1 |-> 1, tXA |-> 0, tP |-> 0, tH |-> 0]
    And rtok becomes <<"tA1", "notok">>
    And alone becomes <<0, -1>>
    And rst becomes <<"verifying", "free">>
    And admitted becomes {"tA1"}
    And mem becomes <<{s1}, {}>>
    And cache becomes {"tA1"}
    When Create(s2,"tP")
    Then rinst becomes <<s1, s2>>
    And shost becomes (s1 :> "p1" @@ s2 :> "p1")
    And sst becomes (s1 :> "member" @@ s2 :> "member")
    And pend becomes { [slot |-> 1, inst |-> s1, tok |-> "tA1"],
    And stok becomes (s1 :> "tA1" @@ s2 :> "tP")
    And sroom becomes (s1 :> 1 @@ s2 :> 2)
    And accN becomes [tA1 |-> 1, tXA |-> 0, tP |-> 1, tH |-> 0]
    And rtok becomes <<"tA1", "tP">>
    And alone becomes <<0, 0>>
    And rst becomes <<"verifying", "verifying">>
    And admitted becomes {"tA1", "tP"}
    And mem becomes <<{s1}, {s2}>>
    And cache becomes {"tA1", "tP"}
# G05 (Error: Invariant HostQueryIsCreator is violated.)
Feature: design counterexample (auto-generated from TLC trace)

  Scenario: G05 counterexample trace
    Given rinst = <<"nos", "nos">>
    And epoch = 0
    And shost = (s1 :> "nohost" @@ s2 :> "nohost")
    And endedI = {}
    And hend = <<0, 0>>
    And fresh = [tA1 |-> TRUE, tXA |-> TRUE, tP |-> TRUE, tH |-> TRUE]
    And sst = (s1 :> "idle" @@ s2 :> "idle")
    And pend = {}
    And why = <<"none", "none">>
    And stok = (s1 :> "notok" @@ s2 :> "notok")
    And vage = <<0, 0>>
    And sroom = (s1 :> 0 @@ s2 :> 0)
    And sreason = (s1 :> "" @@ s2 :> "")
    And empty = <<-1, -1>>
    And accN = [tA1 |-> 0, tXA |-> 0, tP |-> 0, tH |-> 0]
    And rtok = <<"notok", "notok">>
    And alone = <<-1, -1>>
    And rst = <<"free", "free">>
    And openMax = <<0, 0>>
    And claim = <<<<"nos", "nos">>, <<"nos", "nos">>>>
    And born = <<0, 0>>
    And freeN = (s1 :> 0 @@ s2 :> 0)
    And spid = (s1 :> 0 @@ s2 :> 0)
    And admitted = {}
    And mem = <<{}, {}>>
    And seen = <<0, 0>>
    And cache = {}
    And age = <<0, 0>>
    When Create(s1,"tA1")
    Then rinst becomes <<s1, "nos">>
    And shost becomes (s1 :> "p1" @@ s2 :> "nohost")
    And sst becomes (s1 :> "member" @@ s2 :> "idle")
    And pend becomes {[slot |-> 1, inst |-> s1, tok |-> "tA1"]}
    And stok becomes (s1 :> "tA1" @@ s2 :> "notok")
    And sroom becomes (s1 :> 1 @@ s2 :> 0)
    And accN becomes [tA1 |-> 1, tXA |-> 0, tP |-> 0, tH |-> 0]
    And rtok becomes <<"tA1", "notok">>
    And alone becomes <<0, -1>>
    And rst becomes <<"verifying", "free">>
    And admitted becomes {"tA1"}
    And mem becomes <<{s1}, {}>>
    And cache becomes {"tA1"}
    When Create(s2,"tH")
    Then rinst becomes <<s1, s2>>
    And shost becomes (s1 :> "p1" @@ s2 :> "p1")
    And sst becomes (s1 :> "member" @@ s2 :> "member")
    And pend becomes { [slot |-> 1, inst |-> s1, tok |-> "tA1"],
    And stok becomes (s1 :> "tA1" @@ s2 :> "tH")
    And sroom becomes (s1 :> 1 @@ s2 :> 2)
    And accN becomes [tA1 |-> 1, tXA |-> 0, tP |-> 0, tH |-> 1]
    And rtok becomes <<"tA1", "tH">>
    And alone becomes <<0, 0>>
    And rst becomes <<"verifying", "verifying">>
    And admitted becomes {"tA1", "tH"}
    And mem becomes <<{s1}, {s2}>>
    And cache becomes {"tA1", "tH"}
# G06 (Error: Invariant MembersCap is violated.)
Feature: design counterexample (auto-generated from TLC trace)

  Scenario: G06 counterexample trace
    Given rinst = <<"nos", "nos">>
    And epoch = 0
    And shost = (s1 :> "nohost" @@ s2 :> "nohost")
    And endedI = {}
    And hend = <<0, 0>>
    And fresh = [tA1 |-> TRUE, tA2 |-> TRUE]
    And sst = (s1 :> "idle" @@ s2 :> "idle")
    And pend = {}
    And why = <<"none", "none">>
    And stok = (s1 :> "notok" @@ s2 :> "notok")
    And vage = <<0, 0>>
    And sroom = (s1 :> 0 @@ s2 :> 0)
    And sreason = (s1 :> "" @@ s2 :> "")
    And empty = <<-1, -1>>
    And accN = [tA1 |-> 0, tA2 |-> 0]
    And rtok = <<"notok", "notok">>
    And alone = <<-1, -1>>
    And rst = <<"free", "free">>
    And openMax = <<0, 0>>
    And claim = <<<<"nos">>, <<"nos">>>>
    And born = <<0, 0>>
    And freeN = (s1 :> 0 @@ s2 :> 0)
    And spid = (s1 :> 0 @@ s2 :> 0)
    And admitted = {}
    And mem = <<{}, {}>>
    And seen = <<0, 0>>
    And cache = {}
    And age = <<0, 0>>
    When Create(s1,"tA1")
    Then rinst becomes <<s1, "nos">>
    And shost becomes (s1 :> "p1" @@ s2 :> "nohost")
    And sst becomes (s1 :> "member" @@ s2 :> "idle")
    And pend becomes {[slot |-> 1, inst |-> s1, tok |-> "tA1"]}
    And stok becomes (s1 :> "tA1" @@ s2 :> "notok")
    And sroom becomes (s1 :> 1 @@ s2 :> 0)
    And accN becomes [tA1 |-> 1, tA2 |-> 0]
    And rtok becomes <<"tA1", "notok">>
    And alone becomes <<0, -1>>
    And rst becomes <<"verifying", "free">>
    And admitted becomes {"tA1"}
    And mem becomes <<{s1}, {}>>
    And cache becomes {"tA1"}
    When JoinTok(s2,"tA2")
    Then shost becomes (s1 :> "p1" @@ s2 :> "p1")
    And sst becomes (s1 :> "member" @@ s2 :> "member")
    And stok becomes (s1 :> "tA1" @@ s2 :> "tA2")
    And sroom becomes (s1 :> 1 @@ s2 :> 1)
    And accN becomes [tA1 |-> 1, tA2 |-> 1]
    And alone becomes <<-1, -1>>
    And admitted becomes {"tA1", "tA2"}
    And mem becomes <<{s1, s2}, {}>>
    And cache becomes {"tA1", "tA2"}
# G07 (Error: Invariant VerifyingOnlyCreator is violated.)
Feature: design counterexample (auto-generated from TLC trace)

  Scenario: G07 counterexample trace
    Given rinst = <<"nos", "nos">>
    And epoch = 0
    And shost = (s1 :> "nohost" @@ s2 :> "nohost")
    And endedI = {}
    And hend = <<0, 0>>
    And fresh = [tB |-> TRUE, tJ |-> TRUE, tXB |-> TRUE]
    And sst = (s1 :> "idle" @@ s2 :> "idle")
    And pend = {}
    And why = <<"none", "none">>
    And stok = (s1 :> "notok" @@ s2 :> "notok")
    And vage = <<0, 0>>
    And sroom = (s1 :> 0 @@ s2 :> 0)
    And sreason = (s1 :> "" @@ s2 :> "")
    And empty = <<-1, -1>>
    And accN = [tB |-> 0, tJ |-> 0, tXB |-> 0]
    And rtok = <<"notok", "notok">>
    And alone = <<-1, -1>>
    And rst = <<"free", "free">>
    And openMax = <<0, 0>>
    And claim = <<<<"nos", "nos">>, <<"nos", "nos">>>>
    And born = <<0, 0>>
    And freeN = (s1 :> 0 @@ s2 :> 0)
    And spid = (s1 :> 0 @@ s2 :> 0)
    And admitted = {}
    And mem = <<{}, {}>>
    And seen = <<0, 0>>
    And cache = {}
    And age = <<0, 0>>
    When Create(s1,"tB")
    Then rinst becomes <<s1, "nos">>
    And shost becomes (s1 :> "p2" @@ s2 :> "nohost")
    And sst becomes (s1 :> "member" @@ s2 :> "idle")
    And pend becomes {[slot |-> 1, inst |-> s1, tok |-> "tB"]}
    And stok becomes (s1 :> "tB" @@ s2 :> "notok")
    And sroom becomes (s1 :> 1 @@ s2 :> 0)
    And accN becomes [tB |-> 1, tJ |-> 0, tXB |-> 0]
    And rtok becomes <<"tB", "notok">>
    And alone becomes <<0, -1>>
    And rst becomes <<"verifying", "free">>
    And admitted becomes {"tB"}
    And mem becomes <<{s1}, {}>>
    And cache becomes {"tB"}
    When JoinTok(s2,"tJ")
    Then shost becomes (s1 :> "p2" @@ s2 :> "p2")
    And sst becomes (s1 :> "member" @@ s2 :> "member")
    And stok becomes (s1 :> "tB" @@ s2 :> "tJ")
    And sroom becomes (s1 :> 1 @@ s2 :> 1)
    And accN becomes [tB |-> 1, tJ |-> 1, tXB |-> 0]
    And alone becomes <<-1, -1>>
    And admitted becomes {"tB", "tJ"}
    And mem becomes <<{s1, s2}, {}>>
    And cache becomes {"tB", "tJ"}
# G08 (Error: Action property NoJoinIntoEnding is violated.)
Feature: design counterexample (auto-generated from TLC trace)

  Scenario: G08 counterexample trace
    Given rinst = <<"nos", "nos">>
    And epoch = 0
    And shost = (s1 :> "nohost" @@ s2 :> "nohost")
    And endedI = {}
    And hend = <<0, 0>>
    And fresh = [tA1 |-> TRUE, tXA |-> TRUE, tP |-> TRUE, tH |-> TRUE]
    And sst = (s1 :> "idle" @@ s2 :> "idle")
    And pend = {}
    And why = <<"none", "none">>
    And stok = (s1 :> "notok" @@ s2 :> "notok")
    And vage = <<0, 0>>
    And sroom = (s1 :> 0 @@ s2 :> 0)
    And sreason = (s1 :> "" @@ s2 :> "")
    And empty = <<-1, -1>>
    And accN = [tA1 |-> 0, tXA |-> 0, tP |-> 0, tH |-> 0]
    And rtok = <<"notok", "notok">>
    And alone = <<-1, -1>>
    And rst = <<"free", "free">>
    And openMax = <<0, 0>>
    And claim = <<<<"nos", "nos">>, <<"nos", "nos">>>>
    And born = <<0, 0>>
    And freeN = (s1 :> 0 @@ s2 :> 0)
    And spid = (s1 :> 0 @@ s2 :> 0)
    And admitted = {}
    And mem = <<{}, {}>>
    And seen = <<0, 0>>
    And cache = {}
    And age = <<0, 0>>
    When Create(s1,"tA1")
    Then rinst becomes <<s1, "nos">>
    And shost becomes (s1 :> "p1" @@ s2 :> "nohost")
    And sst becomes (s1 :> "member" @@ s2 :> "idle")
    And pend becomes {[slot |-> 1, inst |-> s1, tok |-> "tA1"]}
    And stok becomes (s1 :> "tA1" @@ s2 :> "notok")
    And sroom becomes (s1 :> 1 @@ s2 :> 0)
    And accN becomes [tA1 |-> 1, tXA |-> 0, tP |-> 0, tH |-> 0]
    And rtok becomes <<"tA1", "notok">>
    And alone becomes <<0, -1>>
    And rst becomes <<"verifying", "free">>
    And admitted becomes {"tA1"}
    And mem becomes <<{s1}, {}>>
    And cache becomes {"tA1"}
    When Next
    Then endedI becomes {s1}
    And pend becomes {}
    And why becomes <<"nip05", "none">>
    And rst becomes <<"ending", "free">>
    When JoinOpen(s2,"A","p1")
    Then shost becomes (s1 :> "p1" @@ s2 :> "p1")
    And sst becomes (s1 :> "member" @@ s2 :> "member")
    And sroom becomes (s1 :> 1 @@ s2 :> 1)
    And alone becomes <<-1, -1>>
    And mem becomes <<{s1, s2}, {}>>
# G09 (Error: Invariant AuthRoomTokens is violated.)
Feature: design counterexample (auto-generated from TLC trace)

  Scenario: G09 counterexample trace
    Given rinst = <<"nos", "nos">>
    And epoch = 0
    And shost = (s1 :> "nohost" @@ s2 :> "nohost")
    And endedI = {}
    And hend = <<0, 0>>
    And fresh = [tB |-> TRUE, tJ |-> TRUE, tXB |-> TRUE]
    And sst = (s1 :> "idle" @@ s2 :> "idle")
    And pend = {}
    And why = <<"none", "none">>
    And stok = (s1 :> "notok" @@ s2 :> "notok")
    And vage = <<0, 0>>
    And sroom = (s1 :> 0 @@ s2 :> 0)
    And sreason = (s1 :> "" @@ s2 :> "")
    And empty = <<-1, -1>>
    And accN = [tB |-> 0, tJ |-> 0, tXB |-> 0]
    And rtok = <<"notok", "notok">>
    And alone = <<-1, -1>>
    And rst = <<"free", "free">>
    And openMax = <<0, 0>>
    And claim = <<<<"nos", "nos">>, <<"nos", "nos">>>>
    And born = <<0, 0>>
    And freeN = (s1 :> 0 @@ s2 :> 0)
    And spid = (s1 :> 0 @@ s2 :> 0)
    And admitted = {}
    And mem = <<{}, {}>>
    And seen = <<0, 0>>
    And cache = {}
    And age = <<0, 0>>
    When Create(s1,"tB")
    Then rinst becomes <<s1, "nos">>
    And shost becomes (s1 :> "p2" @@ s2 :> "nohost")
    And sst becomes (s1 :> "member" @@ s2 :> "idle")
    And pend becomes {[slot |-> 1, inst |-> s1, tok |-> "tB"]}
    And stok becomes (s1 :> "tB" @@ s2 :> "notok")
    And sroom becomes (s1 :> 1 @@ s2 :> 0)
    And accN becomes [tB |-> 1, tJ |-> 0, tXB |-> 0]
    And rtok becomes <<"tB", "notok">>
    And alone becomes <<0, -1>>
    And rst becomes <<"verifying", "free">>
    And admitted becomes {"tB"}
    And mem becomes <<{s1}, {}>>
    And cache becomes {"tB"}
    When Next
    Then pend becomes {}
    And rst becomes <<"live", "free">>
    When JoinOpen(s2,"B","p2")
    Then shost becomes (s1 :> "p2" @@ s2 :> "p2")
    And sst becomes (s1 :> "member" @@ s2 :> "member")
    And sroom becomes (s1 :> 1 @@ s2 :> 1)
    And alone becomes <<-1, -1>>
    And mem becomes <<{s1, s2}, {}>>
# G10 (Error: Invariant MembersHostMatch is violated.)
Feature: design counterexample (auto-generated from TLC trace)

  Scenario: G10 counterexample trace
    Given rinst = <<"nos", "nos">>
    And epoch = 0
    And shost = (s1 :> "nohost" @@ s2 :> "nohost")
    And endedI = {}
    And hend = <<0, 0>>
    And fresh = [tA1 |-> TRUE, tXA |-> TRUE, tP |-> TRUE, tH |-> TRUE]
    And sst = (s1 :> "idle" @@ s2 :> "idle")
    And pend = {}
    And why = <<"none", "none">>
    And stok = (s1 :> "notok" @@ s2 :> "notok")
    And vage = <<0, 0>>
    And sroom = (s1 :> 0 @@ s2 :> 0)
    And sreason = (s1 :> "" @@ s2 :> "")
    And empty = <<-1, -1>>
    And accN = [tA1 |-> 0, tXA |-> 0, tP |-> 0, tH |-> 0]
    And rtok = <<"notok", "notok">>
    And alone = <<-1, -1>>
    And rst = <<"free", "free">>
    And openMax = <<0, 0>>
    And claim = <<<<"nos", "nos">>, <<"nos", "nos">>>>
    And born = <<0, 0>>
    And freeN = (s1 :> 0 @@ s2 :> 0)
    And spid = (s1 :> 0 @@ s2 :> 0)
    And admitted = {}
    And mem = <<{}, {}>>
    And seen = <<0, 0>>
    And cache = {}
    And age = <<0, 0>>
    When Create(s1,"tA1")
    Then rinst becomes <<s1, "nos">>
    And shost becomes (s1 :> "p1" @@ s2 :> "nohost")
    And sst becomes (s1 :> "member" @@ s2 :> "idle")
    And pend becomes {[slot |-> 1, inst |-> s1, tok |-> "tA1"]}
    And stok becomes (s1 :> "tA1" @@ s2 :> "notok")
    And sroom becomes (s1 :> 1 @@ s2 :> 0)
    And accN becomes [tA1 |-> 1, tXA |-> 0, tP |-> 0, tH |-> 0]
    And rtok becomes <<"tA1", "notok">>
    And alone becomes <<0, -1>>
    And rst becomes <<"verifying", "free">>
    And admitted becomes {"tA1"}
    And mem becomes <<{s1}, {}>>
    And cache becomes {"tA1"}
    When Next
    Then pend becomes {}
    And rst becomes <<"live", "free">>
    When JoinTok(s2,"tXA")
    Then shost becomes (s1 :> "p1" @@ s2 :> "pX")
    And sst becomes (s1 :> "member" @@ s2 :> "member")
    And stok becomes (s1 :> "tA1" @@ s2 :> "tXA")
    And sroom becomes (s1 :> 1 @@ s2 :> 1)
    And accN becomes [tA1 |-> 1, tXA |-> 1, tP |-> 0, tH |-> 0]
    And alone becomes <<-1, -1>>
    And admitted becomes {"tA1", "tXA"}
    And mem becomes <<{s1, s2}, {}>>
    And cache becomes {"tA1", "tXA"}
# G11 (Error: Invariant MembersHostMatch is violated.)
Feature: design counterexample (auto-generated from TLC trace)

  Scenario: G11 counterexample trace
    Given rinst = <<"nos", "nos">>
    And epoch = 0
    And shost = (s1 :> "nohost" @@ s2 :> "nohost")
    And endedI = {}
    And hend = <<0, 0>>
    And fresh = [tA1 |-> TRUE, tXA |-> TRUE, tP |-> TRUE, tH |-> TRUE]
    And sst = (s1 :> "idle" @@ s2 :> "idle")
    And pend = {}
    And why = <<"none", "none">>
    And stok = (s1 :> "notok" @@ s2 :> "notok")
    And vage = <<0, 0>>
    And sroom = (s1 :> 0 @@ s2 :> 0)
    And sreason = (s1 :> "" @@ s2 :> "")
    And empty = <<-1, -1>>
    And accN = [tA1 |-> 0, tXA |-> 0, tP |-> 0, tH |-> 0]
    And rtok = <<"notok", "notok">>
    And alone = <<-1, -1>>
    And rst = <<"free", "free">>
    And openMax = <<0, 0>>
    And claim = <<<<"nos", "nos">>, <<"nos", "nos">>>>
    And born = <<0, 0>>
    And freeN = (s1 :> 0 @@ s2 :> 0)
    And spid = (s1 :> 0 @@ s2 :> 0)
    And admitted = {}
    And mem = <<{}, {}>>
    And seen = <<0, 0>>
    And cache = {}
    And age = <<0, 0>>
    When Create(s1,"tA1")
    Then rinst becomes <<s1, "nos">>
    And shost becomes (s1 :> "p1" @@ s2 :> "nohost")
    And sst becomes (s1 :> "member" @@ s2 :> "idle")
    And pend becomes {[slot |-> 1, inst |-> s1, tok |-> "tA1"]}
    And stok becomes (s1 :> "tA1" @@ s2 :> "notok")
    And sroom becomes (s1 :> 1 @@ s2 :> 0)
    And accN becomes [tA1 |-> 1, tXA |-> 0, tP |-> 0, tH |-> 0]
    And rtok becomes <<"tA1", "notok">>
    And alone becomes <<0, -1>>
    And rst becomes <<"verifying", "free">>
    And admitted becomes {"tA1"}
    And mem becomes <<{s1}, {}>>
    And cache becomes {"tA1"}
    When Next
    Then pend becomes {}
    And rst becomes <<"live", "free">>
    When JoinOpen(s2,"A","p2")
    Then shost becomes (s1 :> "p1" @@ s2 :> "p2")
    And sst becomes (s1 :> "member" @@ s2 :> "member")
    And sroom becomes (s1 :> 1 @@ s2 :> 1)
    And alone becomes <<-1, -1>>
    And mem becomes <<{s1, s2}, {}>>
# G12 (Error: Invariant TokenOnce is violated.)
Feature: design counterexample (auto-generated from TLC trace)

  Scenario: G12 counterexample trace
    Given rinst = <<"nos", "nos">>
    And epoch = 0
    And shost = (s1 :> "nohost" @@ s2 :> "nohost")
    And endedI = {}
    And hend = <<0, 0>>
    And fresh = [tA1 |-> TRUE, tA2 |-> TRUE]
    And sst = (s1 :> "idle" @@ s2 :> "idle")
    And pend = {}
    And why = <<"none", "none">>
    And stok = (s1 :> "notok" @@ s2 :> "notok")
    And vage = <<0, 0>>
    And sroom = (s1 :> 0 @@ s2 :> 0)
    And sreason = (s1 :> "" @@ s2 :> "")
    And empty = <<-1, -1>>
    And accN = [tA1 |-> 0, tA2 |-> 0]
    And rtok = <<"notok", "notok">>
    And alone = <<-1, -1>>
    And rst = <<"free", "free">>
    And openMax = <<0, 0>>
    And claim = <<<<"nos", "nos">>, <<"nos", "nos">>>>
    And born = <<0, 0>>
    And freeN = (s1 :> 0 @@ s2 :> 0)
    And spid = (s1 :> 0 @@ s2 :> 0)
    And admitted = {}
    And mem = <<{}, {}>>
    And seen = <<0, 0>>
    And cache = {}
    And age = <<0, 0>>
    When Create(s1,"tA1")
    Then rinst becomes <<s1, "nos">>
    And shost becomes (s1 :> "p1" @@ s2 :> "nohost")
    And sst becomes (s1 :> "member" @@ s2 :> "idle")
    And pend becomes {[slot |-> 1, inst |-> s1, tok |-> "tA1"]}
    And stok becomes (s1 :> "tA1" @@ s2 :> "notok")
    And sroom becomes (s1 :> 1 @@ s2 :> 0)
    And accN becomes [tA1 |-> 1, tA2 |-> 0]
    And rtok becomes <<"tA1", "notok">>
    And alone becomes <<0, -1>>
    And rst becomes <<"verifying", "free">>
    And admitted becomes {"tA1"}
    And mem becomes <<{s1}, {}>>
    And cache becomes {"tA1"}
    When JoinTok(s2,"tA1")
    Then shost becomes (s1 :> "p1" @@ s2 :> "p1")
    And sst becomes (s1 :> "member" @@ s2 :> "member")
    And stok becomes (s1 :> "tA1" @@ s2 :> "tA1")
    And sroom becomes (s1 :> 1 @@ s2 :> 1)
    And accN becomes [tA1 |-> 2, tA2 |-> 0]
    And alone becomes <<-1, -1>>
    And mem becomes <<{s1, s2}, {}>>
# G13 (Error: Invariant CacheVerified is violated.)
Feature: design counterexample (auto-generated from TLC trace)

  Scenario: G13 counterexample trace
    Given rinst = <<"nos", "nos">>
    And epoch = 0
    And shost = (s1 :> "nohost" @@ s2 :> "nohost")
    And endedI = {}
    And hend = <<0, 0>>
    And fresh = [tA1 |-> TRUE, tA2 |-> TRUE]
    And sst = (s1 :> "idle" @@ s2 :> "idle")
    And pend = {}
    And why = <<"none", "none">>
    And stok = (s1 :> "notok" @@ s2 :> "notok")
    And vage = <<0, 0>>
    And sroom = (s1 :> 0 @@ s2 :> 0)
    And sreason = (s1 :> "" @@ s2 :> "")
    And empty = <<-1, -1>>
    And accN = [tA1 |-> 0, tA2 |-> 0]
    And rtok = <<"notok", "notok">>
    And alone = <<-1, -1>>
    And rst = <<"free", "free">>
    And openMax = <<0, 0>>
    And claim = <<<<"nos", "nos">>, <<"nos", "nos">>>>
    And born = <<0, 0>>
    And freeN = (s1 :> 0 @@ s2 :> 0)
    And spid = (s1 :> 0 @@ s2 :> 0)
    And admitted = {}
    And mem = <<{}, {}>>
    And seen = <<0, 0>>
    And cache = {}
    And age = <<0, 0>>
    When Create(s1,"tA1")
    Then rinst becomes <<s1, "nos">>
    And shost becomes (s1 :> "p1" @@ s2 :> "nohost")
    And sst becomes (s1 :> "member" @@ s2 :> "idle")
    And pend becomes {[slot |-> 1, inst |-> s1, tok |-> "tA1"]}
    And stok becomes (s1 :> "tA1" @@ s2 :> "notok")
    And sroom becomes (s1 :> 1 @@ s2 :> 0)
    And accN becomes [tA1 |-> 1, tA2 |-> 0]
    And rtok becomes <<"tA1", "notok">>
    And alone becomes <<0, -1>>
    And rst becomes <<"verifying", "free">>
    And admitted becomes {"tA1"}
    And mem becomes <<{s1}, {}>>
    And cache becomes {"tA1"}
    When JoinTok(s2,"tA2")
    Then shost becomes (s1 :> "p1" @@ s2 :> "p1")
    And sst becomes (s1 :> "member" @@ s2 :> "member")
    And stok becomes (s1 :> "tA1" @@ s2 :> "tA2")
    And sroom becomes (s1 :> 1 @@ s2 :> 1)
    And accN becomes [tA1 |-> 1, tA2 |-> 1]
    And alone becomes <<-1, -1>>
    And admitted becomes {"tA1", "tA2"}
    And mem becomes <<{s1, s2}, {}>>
    And cache becomes {"tA1", "tA2"}
# G14 (Error: Invariant CacheHoldsVerified is violated.)
Feature: design counterexample (auto-generated from TLC trace)

  Scenario: G14 counterexample trace
    Given rinst = <<"nos", "nos">>
    And epoch = 0
    And shost = (s1 :> "nohost" @@ s2 :> "nohost")
    And endedI = {}
    And hend = <<0, 0>>
    And fresh = [tA1 |-> TRUE, tA2 |-> TRUE]
    And sst = (s1 :> "idle" @@ s2 :> "idle")
    And pend = {}
    And why = <<"none", "none">>
    And stok = (s1 :> "notok" @@ s2 :> "notok")
    And vage = <<0, 0>>
    And sroom = (s1 :> 0 @@ s2 :> 0)
    And sreason = (s1 :> "" @@ s2 :> "")
    And empty = <<-1, -1>>
    And accN = [tA1 |-> 0, tA2 |-> 0]
    And rtok = <<"notok", "notok">>
    And alone = <<-1, -1>>
    And rst = <<"free", "free">>
    And openMax = <<0, 0>>
    And claim = <<<<"nos", "nos">>, <<"nos", "nos">>>>
    And born = <<0, 0>>
    And freeN = (s1 :> 0 @@ s2 :> 0)
    And spid = (s1 :> 0 @@ s2 :> 0)
    And admitted = {}
    And mem = <<{}, {}>>
    And seen = <<0, 0>>
    And cache = {}
    And age = <<0, 0>>
    When Create(s1,"tA1")
    Then rinst becomes <<s1, "nos">>
    And shost becomes (s1 :> "p1" @@ s2 :> "nohost")
    And sst becomes (s1 :> "member" @@ s2 :> "idle")
    And pend becomes {[slot |-> 1, inst |-> s1, tok |-> "tA1"]}
    And stok becomes (s1 :> "tA1" @@ s2 :> "notok")
    And sroom becomes (s1 :> 1 @@ s2 :> 0)
    And accN becomes [tA1 |-> 1, tA2 |-> 0]
    And rtok becomes <<"tA1", "notok">>
    And alone becomes <<0, -1>>
    And rst becomes <<"verifying", "free">>
    And admitted becomes {"tA1"}
    And mem becomes <<{s1}, {}>>
    And cache becomes {"tA1"}
    When Evict("tA1")
    Then cache becomes {}
# G15 (Error: Invariant TokenOnce is violated.)
Feature: design counterexample (auto-generated from TLC trace)

  Scenario: G15 counterexample trace
    Given rinst = <<"nos", "nos">>
    And epoch = 0
    And shost = (s1 :> "nohost" @@ s2 :> "nohost")
    And endedI = {}
    And hend = <<0, 0>>
    And fresh = [tA1 |-> TRUE, tA2 |-> TRUE]
    And sst = (s1 :> "idle" @@ s2 :> "idle")
    And pend = {}
    And why = <<"none", "none">>
    And stok = (s1 :> "notok" @@ s2 :> "notok")
    And vage = <<0, 0>>
    And sroom = (s1 :> 0 @@ s2 :> 0)
    And sreason = (s1 :> "" @@ s2 :> "")
    And empty = <<-1, -1>>
    And accN = [tA1 |-> 0, tA2 |-> 0]
    And rtok = <<"notok", "notok">>
    And alone = <<-1, -1>>
    And rst = <<"free", "free">>
    And openMax = <<0, 0>>
    And claim = <<<<"nos", "nos">>, <<"nos", "nos">>>>
    And born = <<0, 0>>
    And freeN = (s1 :> 0 @@ s2 :> 0)
    And spid = (s1 :> 0 @@ s2 :> 0)
    And admitted = {}
    And mem = <<{}, {}>>
    And seen = <<0, 0>>
    And cache = {}
    And age = <<0, 0>>
    When Create(s1,"tA1")
    Then rinst becomes <<s1, "nos">>
    And shost becomes (s1 :> "p1" @@ s2 :> "nohost")
    And sst becomes (s1 :> "member" @@ s2 :> "idle")
    And pend becomes {[slot |-> 1, inst |-> s1, tok |-> "tA1"]}
    And stok becomes (s1 :> "tA1" @@ s2 :> "notok")
    And sroom becomes (s1 :> 1 @@ s2 :> 0)
    And accN becomes [tA1 |-> 1, tA2 |-> 0]
    And rtok becomes <<"tA1", "notok">>
    And alone becomes <<0, -1>>
    And rst becomes <<"verifying", "free">>
    And admitted becomes {"tA1"}
    And mem becomes <<{s1}, {}>>
    And cache becomes {"tA1"}
    When TokenStale("tA1")
    Then fresh becomes [tA1 |-> FALSE, tA2 |-> TRUE]
    When Evict("tA1")
    Then cache becomes {}
    When JoinTok(s2,"tA1")
    Then shost becomes (s1 :> "p1" @@ s2 :> "p1")
    And sst becomes (s1 :> "member" @@ s2 :> "member")
    And stok becomes (s1 :> "tA1" @@ s2 :> "tA1")
    And sroom becomes (s1 :> 1 @@ s2 :> 1)
    And accN becomes [tA1 |-> 2, tA2 |-> 0]
    And alone becomes <<-1, -1>>
    And mem becomes <<{s1, s2}, {}>>
    And cache becomes {"tA1"}
# G16 (Error: Invariant CacheVerified is violated.)
Feature: design counterexample (auto-generated from TLC trace)

  Scenario: G16 counterexample trace
    Given rinst = <<"nos", "nos">>
    And epoch = 0
    And shost = (s1 :> "nohost" @@ s2 :> "nohost")
    And endedI = {}
    And hend = <<0, 0>>
    And fresh = [tA1 |-> TRUE, tXA |-> TRUE, tP |-> TRUE, tH |-> TRUE]
    And sst = (s1 :> "idle" @@ s2 :> "idle")
    And pend = {}
    And why = <<"none", "none">>
    And stok = (s1 :> "notok" @@ s2 :> "notok")
    And vage = <<0, 0>>
    And sroom = (s1 :> 0 @@ s2 :> 0)
    And sreason = (s1 :> "" @@ s2 :> "")
    And empty = <<-1, -1>>
    And accN = [tA1 |-> 0, tXA |-> 0, tP |-> 0, tH |-> 0]
    And rtok = <<"notok", "notok">>
    And alone = <<-1, -1>>
    And rst = <<"free", "free">>
    And openMax = <<0, 0>>
    And claim = <<<<"nos", "nos">>, <<"nos", "nos">>>>
    And born = <<0, 0>>
    And freeN = (s1 :> 0 @@ s2 :> 0)
    And spid = (s1 :> 0 @@ s2 :> 0)
    And admitted = {}
    And mem = <<{}, {}>>
    And seen = <<0, 0>>
    And cache = {}
    And age = <<0, 0>>
    When ForgedRefused(s1,"tA1")
    Then sst becomes (s1 :> "gone" @@ s2 :> "idle")
    And sreason becomes (s1 :> "refused" @@ s2 :> "")
    And cache becomes {"tA1"}
# G17 (Error: Invariant ClaimsConsistent is violated.)
Feature: design counterexample (auto-generated from TLC trace)

  Scenario: G17 counterexample trace
    Given rinst = <<"nos", "nos">>
    And epoch = 0
    And shost = (s1 :> "nohost" @@ s2 :> "nohost")
    And endedI = {}
    And hend = <<0, 0>>
    And fresh = [tA1 |-> TRUE, tXA |-> TRUE, tP |-> TRUE, tH |-> TRUE]
    And sst = (s1 :> "idle" @@ s2 :> "idle")
    And pend = {}
    And why = <<"none", "none">>
    And stok = (s1 :> "notok" @@ s2 :> "notok")
    And vage = <<0, 0>>
    And sroom = (s1 :> 0 @@ s2 :> 0)
    And sreason = (s1 :> "" @@ s2 :> "")
    And empty = <<-1, -1>>
    And accN = [tA1 |-> 0, tXA |-> 0, tP |-> 0, tH |-> 0]
    And rtok = <<"notok", "notok">>
    And alone = <<-1, -1>>
    And rst = <<"free", "free">>
    And openMax = <<0, 0>>
    And claim = <<<<"nos", "nos">>, <<"nos", "nos">>>>
    And born = <<0, 0>>
    And freeN = (s1 :> 0 @@ s2 :> 0)
    And spid = (s1 :> 0 @@ s2 :> 0)
    And admitted = {}
    And mem = <<{}, {}>>
    And seen = <<0, 0>>
    And cache = {}
    And age = <<0, 0>>
    When Create(s1,"tA1")
    Then rinst becomes <<s1, "nos">>
    And shost becomes (s1 :> "p1" @@ s2 :> "nohost")
    And sst becomes (s1 :> "member" @@ s2 :> "idle")
    And pend becomes {[slot |-> 1, inst |-> s1, tok |-> "tA1"]}
    And stok becomes (s1 :> "tA1" @@ s2 :> "notok")
    And sroom becomes (s1 :> 1 @@ s2 :> 0)
    And accN becomes [tA1 |-> 1, tXA |-> 0, tP |-> 0, tH |-> 0]
    And rtok becomes <<"tA1", "notok">>
    And alone becomes <<0, -1>>
    And rst becomes <<"verifying", "free">>
    And admitted becomes {"tA1"}
    And mem becomes <<{s1}, {}>>
    And cache becomes {"tA1"}
    When Claim(s1,1)
    Then claim becomes <<<<s1, "nos">>, <<"nos", "nos">>>>
    And spid becomes (s1 :> 1 @@ s2 :> 0)
    When Next
    Then pend becomes {}
    And rst becomes <<"live", "free">>
    When JoinOpen(s2,"A","p1")
    Then shost becomes (s1 :> "p1" @@ s2 :> "p1")
    And sst becomes (s1 :> "member" @@ s2 :> "member")
    And sroom becomes (s1 :> 1 @@ s2 :> 1)
    And alone becomes <<-1, -1>>
    And mem becomes <<{s1, s2}, {}>>
    When Claim(s2,1)
    Then claim becomes <<<<s2, "nos">>, <<"nos", "nos">>>>
    And spid becomes (s1 :> 1 @@ s2 :> 1)
# G18 (Error: Invariant ClaimsConsistent is violated.)
Feature: design counterexample (auto-generated from TLC trace)

  Scenario: G18 counterexample trace
    Given rinst = <<"nos", "nos">>
    And epoch = 0
    And shost = (s1 :> "nohost" @@ s2 :> "nohost")
    And endedI = {}
    And hend = <<0, 0>>
    And fresh = [tA1 |-> TRUE, tXA |-> TRUE, tP |-> TRUE, tH |-> TRUE]
    And sst = (s1 :> "idle" @@ s2 :> "idle")
    And pend = {}
    And why = <<"none", "none">>
    And stok = (s1 :> "notok" @@ s2 :> "notok")
    And vage = <<0, 0>>
    And sroom = (s1 :> 0 @@ s2 :> 0)
    And sreason = (s1 :> "" @@ s2 :> "")
    And empty = <<-1, -1>>
    And accN = [tA1 |-> 0, tXA |-> 0, tP |-> 0, tH |-> 0]
    And rtok = <<"notok", "notok">>
    And alone = <<-1, -1>>
    And rst = <<"free", "free">>
    And openMax = <<0, 0>>
    And claim = <<<<"nos", "nos">>, <<"nos", "nos">>>>
    And born = <<0, 0>>
    And freeN = (s1 :> 0 @@ s2 :> 0)
    And spid = (s1 :> 0 @@ s2 :> 0)
    And admitted = {}
    And mem = <<{}, {}>>
    And seen = <<0, 0>>
    And cache = {}
    And age = <<0, 0>>
    When Create(s1,"tA1")
    Then rinst becomes <<s1, "nos">>
    And shost becomes (s1 :> "p1" @@ s2 :> "nohost")
    And sst becomes (s1 :> "member" @@ s2 :> "idle")
    And pend becomes {[slot |-> 1, inst |-> s1, tok |-> "tA1"]}
    And stok becomes (s1 :> "tA1" @@ s2 :> "notok")
    And sroom becomes (s1 :> 1 @@ s2 :> 0)
    And accN becomes [tA1 |-> 1, tXA |-> 0, tP |-> 0, tH |-> 0]
    And rtok becomes <<"tA1", "notok">>
    And alone becomes <<0, -1>>
    And rst becomes <<"verifying", "free">>
    And admitted becomes {"tA1"}
    And mem becomes <<{s1}, {}>>
    And cache becomes {"tA1"}
    When Claim(s1,1)
    Then claim becomes <<<<s1, "nos">>, <<"nos", "nos">>>>
    And spid becomes (s1 :> 1 @@ s2 :> 0)
    When Claim(s1,2)
    Then claim becomes <<<<s1, s1>>, <<"nos", "nos">>>>
    And spid becomes (s1 :> 2 @@ s2 :> 0)
# G19 (Error: Invariant ClaimsConsistent is violated.)
Feature: design counterexample (auto-generated from TLC trace)

  Scenario: G19 counterexample trace
    Given rinst = <<"nos", "nos">>
    And epoch = 0
    And shost = (s1 :> "nohost" @@ s2 :> "nohost")
    And endedI = {}
    And hend = <<0, 0>>
    And fresh = [tA1 |-> TRUE, tXA |-> TRUE, tP |-> TRUE, tH |-> TRUE]
    And sst = (s1 :> "idle" @@ s2 :> "idle")
    And pend = {}
    And why = <<"none", "none">>
    And stok = (s1 :> "notok" @@ s2 :> "notok")
    And vage = <<0, 0>>
    And sroom = (s1 :> 0 @@ s2 :> 0)
    And sreason = (s1 :> "" @@ s2 :> "")
    And empty = <<-1, -1>>
    And accN = [tA1 |-> 0, tXA |-> 0, tP |-> 0, tH |-> 0]
    And rtok = <<"notok", "notok">>
    And alone = <<-1, -1>>
    And rst = <<"free", "free">>
    And openMax = <<0, 0>>
    And claim = <<<<"nos", "nos">>, <<"nos", "nos">>>>
    And born = <<0, 0>>
    And freeN = (s1 :> 0 @@ s2 :> 0)
    And spid = (s1 :> 0 @@ s2 :> 0)
    And admitted = {}
    And mem = <<{}, {}>>
    And seen = <<0, 0>>
    And cache = {}
    And age = <<0, 0>>
    When Create(s1,"tA1")
    Then rinst becomes <<s1, "nos">>
    And shost becomes (s1 :> "p1" @@ s2 :> "nohost")
    And sst becomes (s1 :> "member" @@ s2 :> "idle")
    And pend becomes {[slot |-> 1, inst |-> s1, tok |-> "tA1"]}
    And stok becomes (s1 :> "tA1" @@ s2 :> "notok")
    And sroom becomes (s1 :> 1 @@ s2 :> 0)
    And accN becomes [tA1 |-> 1, tXA |-> 0, tP |-> 0, tH |-> 0]
    And rtok becomes <<"tA1", "notok">>
    And alone becomes <<0, -1>>
    And rst becomes <<"verifying", "free">>
    And admitted becomes {"tA1"}
    And mem becomes <<{s1}, {}>>
    And cache becomes {"tA1"}
    When Claim(s1,1)
    Then claim becomes <<<<s1, "nos">>, <<"nos", "nos">>>>
    And spid becomes (s1 :> 1 @@ s2 :> 0)
    When Leave(s1)
    Then sst becomes (s1 :> "gone" @@ s2 :> "idle")
    And empty becomes <<0, -1>>
    And alone becomes <<-1, -1>>
    And spid becomes (s1 :> 0 @@ s2 :> 0)
    And mem becomes <<{}, {}>>
# G20 (Error: Invariant TimerShape is violated.)
Feature: design counterexample (auto-generated from TLC trace)

  Scenario: G20 counterexample trace
    Given rinst = <<"nos", "nos">>
    And epoch = 0
    And shost = (s1 :> "nohost" @@ s2 :> "nohost")
    And endedI = {}
    And hend = <<0, 0>>
    And fresh = [tA1 |-> TRUE, tXA |-> TRUE, tP |-> TRUE, tH |-> TRUE]
    And sst = (s1 :> "idle" @@ s2 :> "idle")
    And pend = {}
    And why = <<"none", "none">>
    And stok = (s1 :> "notok" @@ s2 :> "notok")
    And vage = <<0, 0>>
    And sroom = (s1 :> 0 @@ s2 :> 0)
    And sreason = (s1 :> "" @@ s2 :> "")
    And empty = <<-1, -1>>
    And accN = [tA1 |-> 0, tXA |-> 0, tP |-> 0, tH |-> 0]
    And rtok = <<"notok", "notok">>
    And alone = <<-1, -1>>
    And rst = <<"free", "free">>
    And openMax = <<0, 0>>
    And claim = <<<<"nos", "nos">>, <<"nos", "nos">>>>
    And born = <<0, 0>>
    And freeN = (s1 :> 0 @@ s2 :> 0)
    And spid = (s1 :> 0 @@ s2 :> 0)
    And admitted = {}
    And mem = <<{}, {}>>
    And seen = <<0, 0>>
    And cache = {}
    And age = <<0, 0>>
    When Create(s1,"tA1")
    Then rinst becomes <<s1, "nos">>
    And shost becomes (s1 :> "p1" @@ s2 :> "nohost")
    And sst becomes (s1 :> "member" @@ s2 :> "idle")
    And pend becomes {[slot |-> 1, inst |-> s1, tok |-> "tA1"]}
    And stok becomes (s1 :> "tA1" @@ s2 :> "notok")
    And sroom becomes (s1 :> 1 @@ s2 :> 0)
    And accN becomes [tA1 |-> 1, tXA |-> 0, tP |-> 0, tH |-> 0]
    And rtok becomes <<"tA1", "notok">>
    And alone becomes <<0, -1>>
    And rst becomes <<"verifying", "free">>
    And admitted becomes {"tA1"}
    And mem becomes <<{s1}, {}>>
    And cache becomes {"tA1"}
    When Leave(s1)
    Then sst becomes (s1 :> "gone" @@ s2 :> "idle")
    And empty becomes <<0, -1>>
    And mem becomes <<{}, {}>>
# G21 (Error: Action property EndJustified is violated.)
Feature: design counterexample (auto-generated from TLC trace)

  Scenario: G21 counterexample trace
    Given rinst = <<"nos", "nos">>
    And epoch = 0
    And shost = (s1 :> "nohost" @@ s2 :> "nohost")
    And endedI = {}
    And hend = <<0, 0>>
    And fresh = [tA1 |-> TRUE, tXA |-> TRUE, tP |-> TRUE, tH |-> TRUE]
    And sst = (s1 :> "idle" @@ s2 :> "idle")
    And pend = {}
    And why = <<"none", "none">>
    And stok = (s1 :> "notok" @@ s2 :> "notok")
    And vage = <<0, 0>>
    And sroom = (s1 :> 0 @@ s2 :> 0)
    And sreason = (s1 :> "" @@ s2 :> "")
    And empty = <<-1, -1>>
    And accN = [tA1 |-> 0, tXA |-> 0, tP |-> 0, tH |-> 0]
    And rtok = <<"notok", "notok">>
    And alone = <<-1, -1>>
    And rst = <<"free", "free">>
    And openMax = <<0, 0>>
    And claim = <<<<"nos", "nos">>, <<"nos", "nos">>>>
    And born = <<0, 0>>
    And freeN = (s1 :> 0 @@ s2 :> 0)
    And spid = (s1 :> 0 @@ s2 :> 0)
    And admitted = {}
    And mem = <<{}, {}>>
    And seen = <<0, 0>>
    And cache = {}
    And age = <<0, 0>>
    When Create(s1,"tXA")
    Then rinst becomes <<s1, "nos">>
    And shost becomes (s1 :> "pX" @@ s2 :> "nohost")
    And sst becomes (s1 :> "member" @@ s2 :> "idle")
    And pend becomes {[slot |-> 1, inst |-> s1, tok |-> "tXA"]}
    And stok becomes (s1 :> "tXA" @@ s2 :> "notok")
    And sroom becomes (s1 :> 1 @@ s2 :> 0)
    And accN becomes [tA1 |-> 0, tXA |-> 1, tP |-> 0, tH |-> 0]
    And rtok becomes <<"tXA", "notok">>
    And alone becomes <<0, -1>>
    And rst becomes <<"verifying", "free">>
    And admitted becomes {"tXA"}
    And mem becomes <<{s1}, {}>>
    And cache becomes {"tXA"}
    When Leave(s1)
    Then sst becomes (s1 :> "gone" @@ s2 :> "idle")
    And empty becomes <<0, -1>>
    And alone becomes <<-1, -1>>
    And mem becomes <<{}, {}>>
    When HostEnded(1,0)
    Then endedI becomes {s1}
    And why becomes <<"host", "none">>
    And rst becomes <<"ending", "free">>
    When FreeSlot(1)
    Then rinst becomes <<"nos", "nos">>
    And why becomes <<"none", "none">>
    And empty becomes <<-1, -1>>
    And rtok becomes <<"notok", "notok">>
    And rst becomes <<"free", "free">>
    And freeN becomes (s1 :> 1 @@ s2 :> 0)
    When Create(s2,"tA1")
    Then rinst becomes <<s2, "nos">>
    And shost becomes (s1 :> "pX" @@ s2 :> "p1")
    And sst becomes (s1 :> "gone" @@ s2 :> "member")
    And pend becomes { [slot |-> 1, inst |-> s1, tok |-> "tXA"],
    And stok becomes (s1 :> "tXA" @@ s2 :> "tA1")
    And sroom becomes (s1 :> 1 @@ s2 :> 1)
    And accN becomes [tA1 |-> 1, tXA |-> 1, tP |-> 0, tH |-> 0]
    And rtok becomes <<"tA1", "notok">>
    And alone becomes <<0, -1>>
    And rst becomes <<"verifying", "free">>
    And admitted becomes {"tA1", "tXA"}
    And mem becomes <<{s2}, {}>>
    And cache becomes {"tA1", "tXA"}
    When Next
    Then endedI becomes {s1, s2}
    And pend becomes {[slot |-> 1, inst |-> s2, tok |-> "tA1"]}
    And why becomes <<"nip05", "none">>
    And rst becomes <<"ending", "free">>
# G22 (Error: Invariant LiveCreatorVerified is violated.)
Feature: design counterexample (auto-generated from TLC trace)

  Scenario: G22 counterexample trace
    Given rinst = <<"nos", "nos">>
    And epoch = 0
    And shost = (s1 :> "nohost" @@ s2 :> "nohost")
    And endedI = {}
    And hend = <<0, 0>>
    And fresh = [tA1 |-> TRUE, tXA |-> TRUE, tP |-> TRUE, tH |-> TRUE]
    And sst = (s1 :> "idle" @@ s2 :> "idle")
    And pend = {}
    And why = <<"none", "none">>
    And stok = (s1 :> "notok" @@ s2 :> "notok")
    And vage = <<0, 0>>
    And sroom = (s1 :> 0 @@ s2 :> 0)
    And sreason = (s1 :> "" @@ s2 :> "")
    And empty = <<-1, -1>>
    And accN = [tA1 |-> 0, tXA |-> 0, tP |-> 0, tH |-> 0]
    And rtok = <<"notok", "notok">>
    And alone = <<-1, -1>>
    And rst = <<"free", "free">>
    And openMax = <<0, 0>>
    And claim = <<<<"nos", "nos">>, <<"nos", "nos">>>>
    And born = <<0, 0>>
    And freeN = (s1 :> 0 @@ s2 :> 0)
    And spid = (s1 :> 0 @@ s2 :> 0)
    And admitted = {}
    And mem = <<{}, {}>>
    And seen = <<0, 0>>
    And cache = {}
    And age = <<0, 0>>
    When Create(s1,"tA1")
    Then rinst becomes <<s1, "nos">>
    And shost becomes (s1 :> "p1" @@ s2 :> "nohost")
    And sst becomes (s1 :> "member" @@ s2 :> "idle")
    And pend becomes {[slot |-> 1, inst |-> s1, tok |-> "tA1"]}
    And stok becomes (s1 :> "tA1" @@ s2 :> "notok")
    And sroom becomes (s1 :> 1 @@ s2 :> 0)
    And accN becomes [tA1 |-> 1, tXA |-> 0, tP |-> 0, tH |-> 0]
    And rtok becomes <<"tA1", "notok">>
    And alone becomes <<0, -1>>
    And rst becomes <<"verifying", "free">>
    And admitted becomes {"tA1"}
    And mem becomes <<{s1}, {}>>
    And cache becomes {"tA1"}
    When Leave(s1)
    Then sst becomes (s1 :> "gone" @@ s2 :> "idle")
    And empty becomes <<0, -1>>
    And alone becomes <<-1, -1>>
    And mem becomes <<{}, {}>>
    When HostEnded(1,0)
    Then endedI becomes {s1}
    And why becomes <<"host", "none">>
    And rst becomes <<"ending", "free">>
    When FreeSlot(1)
    Then rinst becomes <<"nos", "nos">>
    And why becomes <<"none", "none">>
    And empty becomes <<-1, -1>>
    And rtok becomes <<"notok", "notok">>
    And rst becomes <<"free", "free">>
    And freeN becomes (s1 :> 1 @@ s2 :> 0)
    When Create(s2,"tXA")
    Then rinst becomes <<s2, "nos">>
    And shost becomes (s1 :> "p1" @@ s2 :> "pX")
    And sst becomes (s1 :> "gone" @@ s2 :> "member")
    And pend becomes { [slot |-> 1, inst |-> s1, tok |-> "tA1"],
    And stok becomes (s1 :> "tA1" @@ s2 :> "tXA")
    And sroom becomes (s1 :> 1 @@ s2 :> 1)
    And accN becomes [tA1 |-> 1, tXA |-> 1, tP |-> 0, tH |-> 0]
    And rtok becomes <<"tXA", "notok">>
    And alone becomes <<0, -1>>
    And rst becomes <<"verifying", "free">>
    And admitted becomes {"tA1", "tXA"}
    And mem becomes <<{s2}, {}>>
    And cache becomes {"tA1", "tXA"}
    When Next
    Then pend becomes {[slot |-> 1, inst |-> s2, tok |-> "tXA"]}
    And rst becomes <<"live", "free">>
# G23 (Error: Invariant EndedStaysEnding is violated.)
Feature: design counterexample (auto-generated from TLC trace)

  Scenario: G23 counterexample trace
    Given rinst = <<"nos", "nos">>
    And epoch = 0
    And shost = (s1 :> "nohost" @@ s2 :> "nohost")
    And endedI = {}
    And hend = <<0, 0>>
    And fresh = [tA1 |-> TRUE, tXA |-> TRUE, tP |-> TRUE, tH |-> TRUE]
    And sst = (s1 :> "idle" @@ s2 :> "idle")
    And pend = {}
    And why = <<"none", "none">>
    And stok = (s1 :> "notok" @@ s2 :> "notok")
    And vage = <<0, 0>>
    And sroom = (s1 :> 0 @@ s2 :> 0)
    And sreason = (s1 :> "" @@ s2 :> "")
    And empty = <<-1, -1>>
    And accN = [tA1 |-> 0, tXA |-> 0, tP |-> 0, tH |-> 0]
    And rtok = <<"notok", "notok">>
    And alone = <<-1, -1>>
    And rst = <<"free", "free">>
    And openMax = <<0, 0>>
    And claim = <<<<"nos", "nos">>, <<"nos", "nos">>>>
    And born = <<0, 0>>
    And freeN = (s1 :> 0 @@ s2 :> 0)
    And spid = (s1 :> 0 @@ s2 :> 0)
    And admitted = {}
    And mem = <<{}, {}>>
    And seen = <<0, 0>>
    And cache = {}
    And age = <<0, 0>>
    When Create(s1,"tA1")
    Then rinst becomes <<s1, "nos">>
    And shost becomes (s1 :> "p1" @@ s2 :> "nohost")
    And sst becomes (s1 :> "member" @@ s2 :> "idle")
    And pend becomes {[slot |-> 1, inst |-> s1, tok |-> "tA1"]}
    And stok becomes (s1 :> "tA1" @@ s2 :> "notok")
    And sroom becomes (s1 :> 1 @@ s2 :> 0)
    And accN becomes [tA1 |-> 1, tXA |-> 0, tP |-> 0, tH |-> 0]
    And rtok becomes <<"tA1", "notok">>
    And alone becomes <<0, -1>>
    And rst becomes <<"verifying", "free">>
    And admitted becomes {"tA1"}
    And mem becomes <<{s1}, {}>>
    And cache becomes {"tA1"}
    When HostEnded(1,0)
    Then endedI becomes {s1}
    And why becomes <<"host", "none">>
    And rst becomes <<"ending", "free">>
    When Next
    Then pend becomes {}
    And rst becomes <<"live", "free">>
# G24 (Error: Invariant HostEndValid is violated.)
Feature: design counterexample (auto-generated from TLC trace)

  Scenario: G24 counterexample trace
    Given rinst = <<"nos", "nos">>
    And epoch = 0
    And shost = (s1 :> "nohost" @@ s2 :> "nohost")
    And endedI = {}
    And hend = <<0, 0>>
    And fresh = [tA1 |-> TRUE, tA2 |-> TRUE]
    And sst = (s1 :> "idle" @@ s2 :> "idle")
    And pend = {}
    And why = <<"none", "none">>
    And stok = (s1 :> "notok" @@ s2 :> "notok")
    And vage = <<0, 0>>
    And sroom = (s1 :> 0 @@ s2 :> 0)
    And sreason = (s1 :> "" @@ s2 :> "")
    And empty = <<-1, -1>>
    And accN = [tA1 |-> 0, tA2 |-> 0]
    And rtok = <<"notok", "notok">>
    And alone = <<-1, -1>>
    And rst = <<"free", "free">>
    And openMax = <<0, 0>>
    And claim = <<<<"nos", "nos">>, <<"nos", "nos">>>>
    And born = <<0, 0>>
    And freeN = (s1 :> 0 @@ s2 :> 0)
    And spid = (s1 :> 0 @@ s2 :> 0)
    And admitted = {}
    And mem = <<{}, {}>>
    And seen = <<0, 0>>
    And cache = {}
    And age = <<0, 0>>
    When Create(s1,"tA1")
    Then rinst becomes <<s1, "nos">>
    And shost becomes (s1 :> "p1" @@ s2 :> "nohost")
    And sst becomes (s1 :> "member" @@ s2 :> "idle")
    And pend becomes {[slot |-> 1, inst |-> s1, tok |-> "tA1"]}
    And stok becomes (s1 :> "tA1" @@ s2 :> "notok")
    And sroom becomes (s1 :> 1 @@ s2 :> 0)
    And accN becomes [tA1 |-> 1, tA2 |-> 0]
    And rtok becomes <<"tA1", "notok">>
    And alone becomes <<0, -1>>
    And rst becomes <<"verifying", "free">>
    And admitted becomes {"tA1"}
    And mem becomes <<{s1}, {}>>
    And cache becomes {"tA1"}
    When HostOpenSeen(1,1)
    Then openMax becomes <<1, 0>>
    And seen becomes <<1, 0>>
    When HostEnded(1,0)
    Then endedI becomes {s1}
    And why becomes <<"host", "none">>
    And rst becomes <<"ending", "free">>
# G25 (Error: Invariant MemberConsistent is violated.)
Feature: design counterexample (auto-generated from TLC trace)

  Scenario: G25 counterexample trace
    Given rinst = <<"nos", "nos">>
    And epoch = 0
    And shost = (s1 :> "nohost" @@ s2 :> "nohost")
    And endedI = {}
    And hend = <<0, 0>>
    And fresh = [tA1 |-> TRUE, tXA |-> TRUE, tP |-> TRUE, tH |-> TRUE]
    And sst = (s1 :> "idle" @@ s2 :> "idle")
    And pend = {}
    And why = <<"none", "none">>
    And stok = (s1 :> "notok" @@ s2 :> "notok")
    And vage = <<0, 0>>
    And sroom = (s1 :> 0 @@ s2 :> 0)
    And sreason = (s1 :> "" @@ s2 :> "")
    And empty = <<-1, -1>>
    And accN = [tA1 |-> 0, tXA |-> 0, tP |-> 0, tH |-> 0]
    And rtok = <<"notok", "notok">>
    And alone = <<-1, -1>>
    And rst = <<"free", "free">>
    And openMax = <<0, 0>>
    And claim = <<<<"nos", "nos">>, <<"nos", "nos">>>>
    And born = <<0, 0>>
    And freeN = (s1 :> 0 @@ s2 :> 0)
    And spid = (s1 :> 0 @@ s2 :> 0)
    And admitted = {}
    And mem = <<{}, {}>>
    And seen = <<0, 0>>
    And cache = {}
    And age = <<0, 0>>
    When Create(s1,"tA1")
    Then rinst becomes <<s1, "nos">>
    And shost becomes (s1 :> "p1" @@ s2 :> "nohost")
    And sst becomes (s1 :> "member" @@ s2 :> "idle")
    And pend becomes {[slot |-> 1, inst |-> s1, tok |-> "tA1"]}
    And stok becomes (s1 :> "tA1" @@ s2 :> "notok")
    And sroom becomes (s1 :> 1 @@ s2 :> 0)
    And accN becomes [tA1 |-> 1, tXA |-> 0, tP |-> 0, tH |-> 0]
    And rtok becomes <<"tA1", "notok">>
    And alone becomes <<0, -1>>
    And rst becomes <<"verifying", "free">>
    And admitted becomes {"tA1"}
    And mem becomes <<{s1}, {}>>
    And cache becomes {"tA1"}
    When ForgedRefused(s2,"tA1")
    Then sst becomes (s1 :> "member" @@ s2 :> "gone")
    And sreason becomes (s1 :> "" @@ s2 :> "refused")
    When Next
    Then endedI becomes {s1}
    And pend becomes {}
    And why becomes <<"nip05", "none">>
    And rst becomes <<"ending", "free">>
    When FreeSlot(1)
    Then rinst becomes <<"nos", "nos">>
    And why becomes <<"none", "none">>
    And rtok becomes <<"notok", "notok">>
    And alone becomes <<-1, -1>>
    And rst becomes <<"free", "free">>
    And freeN becomes (s1 :> 1 @@ s2 :> 0)
# G26 (Error: Invariant FreedOnce is violated.)
Feature: design counterexample (auto-generated from TLC trace)

  Scenario: G26 counterexample trace
    Given rinst = <<"nos", "nos">>
    And epoch = 0
    And shost = (s1 :> "nohost" @@ s2 :> "nohost")
    And endedI = {}
    And hend = <<0, 0>>
    And fresh = [tA1 |-> TRUE, tXA |-> TRUE, tP |-> TRUE, tH |-> TRUE]
    And sst = (s1 :> "idle" @@ s2 :> "idle")
    And pend = {}
    And why = <<"none", "none">>
    And stok = (s1 :> "notok" @@ s2 :> "notok")
    And vage = <<0, 0>>
    And sroom = (s1 :> 0 @@ s2 :> 0)
    And sreason = (s1 :> "" @@ s2 :> "")
    And empty = <<-1, -1>>
    And accN = [tA1 |-> 0, tXA |-> 0, tP |-> 0, tH |-> 0]
    And rtok = <<"notok", "notok">>
    And alone = <<-1, -1>>
    And rst = <<"free", "free">>
    And openMax = <<0, 0>>
    And claim = <<<<"nos", "nos">>, <<"nos", "nos">>>>
    And born = <<0, 0>>
    And freeN = (s1 :> 0 @@ s2 :> 0)
    And spid = (s1 :> 0 @@ s2 :> 0)
    And admitted = {}
    And mem = <<{}, {}>>
    And seen = <<0, 0>>
    And cache = {}
    And age = <<0, 0>>
    When Create(s1,"tA1")
    Then rinst becomes <<s1, "nos">>
    And shost becomes (s1 :> "p1" @@ s2 :> "nohost")
    And sst becomes (s1 :> "member" @@ s2 :> "idle")
    And pend becomes {[slot |-> 1, inst |-> s1, tok |-> "tA1"]}
    And stok becomes (s1 :> "tA1" @@ s2 :> "notok")
    And sroom becomes (s1 :> 1 @@ s2 :> 0)
    And accN becomes [tA1 |-> 1, tXA |-> 0, tP |-> 0, tH |-> 0]
    And rtok becomes <<"tA1", "notok">>
    And alone becomes <<0, -1>>
    And rst becomes <<"verifying", "free">>
    And admitted becomes {"tA1"}
    And mem becomes <<{s1}, {}>>
    And cache becomes {"tA1"}
    When Leave(s1)
    Then sst becomes (s1 :> "gone" @@ s2 :> "idle")
    And empty becomes <<0, -1>>
    And alone becomes <<-1, -1>>
    And mem becomes <<{}, {}>>
    When FreeSlot(1)
    Then rinst becomes <<"nos", "nos">>
    And empty becomes <<-1, -1>>
    And rtok becomes <<"notok", "notok">>
    And rst becomes <<"free", "free">>
    And freeN becomes (s1 :> 1 @@ s2 :> 0)
# G27 (Error: Invariant ClosingHasReason is violated.)
Feature: design counterexample (auto-generated from TLC trace)

  Scenario: G27 counterexample trace
    Given rinst = <<"nos", "nos">>
    And epoch = 0
    And shost = (s1 :> "nohost" @@ s2 :> "nohost")
    And endedI = {}
    And hend = <<0, 0>>
    And fresh = [tA1 |-> TRUE, tXA |-> TRUE, tP |-> TRUE, tH |-> TRUE]
    And sst = (s1 :> "idle" @@ s2 :> "idle")
    And pend = {}
    And why = <<"none", "none">>
    And stok = (s1 :> "notok" @@ s2 :> "notok")
    And vage = <<0, 0>>
    And sroom = (s1 :> 0 @@ s2 :> 0)
    And sreason = (s1 :> "" @@ s2 :> "")
    And empty = <<-1, -1>>
    And accN = [tA1 |-> 0, tXA |-> 0, tP |-> 0, tH |-> 0]
    And rtok = <<"notok", "notok">>
    And alone = <<-1, -1>>
    And rst = <<"free", "free">>
    And openMax = <<0, 0>>
    And claim = <<<<"nos", "nos">>, <<"nos", "nos">>>>
    And born = <<0, 0>>
    And freeN = (s1 :> 0 @@ s2 :> 0)
    And spid = (s1 :> 0 @@ s2 :> 0)
    And admitted = {}
    And mem = <<{}, {}>>
    And seen = <<0, 0>>
    And cache = {}
    And age = <<0, 0>>
    When Create(s1,"tA1")
    Then rinst becomes <<s1, "nos">>
    And shost becomes (s1 :> "p1" @@ s2 :> "nohost")
    And sst becomes (s1 :> "member" @@ s2 :> "idle")
    And pend becomes {[slot |-> 1, inst |-> s1, tok |-> "tA1"]}
    And stok becomes (s1 :> "tA1" @@ s2 :> "notok")
    And sroom becomes (s1 :> 1 @@ s2 :> 0)
    And accN becomes [tA1 |-> 1, tXA |-> 0, tP |-> 0, tH |-> 0]
    And rtok becomes <<"tA1", "notok">>
    And alone becomes <<0, -1>>
    And rst becomes <<"verifying", "free">>
    And admitted becomes {"tA1"}
    And mem becomes <<{s1}, {}>>
    And cache becomes {"tA1"}
    When Next
    Then endedI becomes {s1}
    And pend becomes {}
    And why becomes <<"nip05", "none">>
    And rst becomes <<"ending", "free">>
    When CloseMember(1,s1)
    Then sst becomes (s1 :> "closing" @@ s2 :> "idle")
    And empty becomes <<0, -1>>
    And alone becomes <<-1, -1>>
    And mem becomes <<{}, {}>>
# G28 (Error: Invariant Confined is violated.)
Feature: design counterexample (auto-generated from TLC trace)

  Scenario: G28 counterexample trace
    Given rinst = <<"nos", "nos">>
    And epoch = 0
    And shost = (s1 :> "nohost" @@ s2 :> "nohost")
    And endedI = {}
    And hend = <<0, 0>>
    And fresh = [tA1 |-> TRUE, tXA |-> TRUE, tP |-> TRUE, tH |-> TRUE]
    And sst = (s1 :> "idle" @@ s2 :> "idle")
    And pend = {}
    And why = <<"none", "none">>
    And stok = (s1 :> "notok" @@ s2 :> "notok")
    And vage = <<0, 0>>
    And sroom = (s1 :> 0 @@ s2 :> 0)
    And sreason = (s1 :> "" @@ s2 :> "")
    And empty = <<-1, -1>>
    And accN = [tA1 |-> 0, tXA |-> 0, tP |-> 0, tH |-> 0]
    And rtok = <<"notok", "notok">>
    And alone = <<-1, -1>>
    And rst = <<"free", "free">>
    And openMax = <<0, 0>>
    And claim = <<<<"nos", "nos">>, <<"nos", "nos">>>>
    And born = <<0, 0>>
    And freeN = (s1 :> 0 @@ s2 :> 0)
    And spid = (s1 :> 0 @@ s2 :> 0)
    And admitted = {}
    And mem = <<{}, {}>>
    And seen = <<0, 0>>
    And cache = {}
    And age = <<0, 0>>
    When Create(s1,"tA1")
    Then rinst becomes <<s1, "nos">>
    And shost becomes (s1 :> "p1" @@ s2 :> "nohost")
    And sst becomes (s1 :> "member" @@ s2 :> "idle")
    And pend becomes {[slot |-> 1, inst |-> s1, tok |-> "tA1"]}
    And stok becomes (s1 :> "tA1" @@ s2 :> "notok")
    And sroom becomes (s1 :> 1 @@ s2 :> 0)
    And accN becomes [tA1 |-> 1, tXA |-> 0, tP |-> 0, tH |-> 0]
    And rtok becomes <<"tA1", "notok">>
    And alone becomes <<0, -1>>
    And rst becomes <<"verifying", "free">>
    And admitted becomes {"tA1"}
    And mem becomes <<{s1}, {}>>
    And cache becomes {"tA1"}
    When Leave(s1)
    Then sst becomes (s1 :> "gone" @@ s2 :> "idle")
    And empty becomes <<0, -1>>
    And alone becomes <<-1, -1>>
    And mem becomes <<{}, {}>>
# G29 (Error: Invariant Confined is violated.)
Feature: design counterexample (auto-generated from TLC trace)

  Scenario: G29 counterexample trace
    Given rinst = <<"nos", "nos">>
    And epoch = 0
    And shost = (s1 :> "nohost" @@ s2 :> "nohost")
    And endedI = {}
    And hend = <<0, 0>>
    And fresh = [tA1 |-> TRUE, tXA |-> TRUE, tP |-> TRUE, tH |-> TRUE]
    And sst = (s1 :> "idle" @@ s2 :> "idle")
    And pend = {}
    And why = <<"none", "none">>
    And stok = (s1 :> "notok" @@ s2 :> "notok")
    And vage = <<0, 0>>
    And sroom = (s1 :> 0 @@ s2 :> 0)
    And sreason = (s1 :> "" @@ s2 :> "")
    And empty = <<-1, -1>>
    And accN = [tA1 |-> 0, tXA |-> 0, tP |-> 0, tH |-> 0]
    And rtok = <<"notok", "notok">>
    And alone = <<-1, -1>>
    And rst = <<"free", "free">>
    And openMax = <<0, 0>>
    And claim = <<<<"nos", "nos">>, <<"nos", "nos">>>>
    And born = <<0, 0>>
    And freeN = (s1 :> 0 @@ s2 :> 0)
    And spid = (s1 :> 0 @@ s2 :> 0)
    And admitted = {}
    And mem = <<{}, {}>>
    And seen = <<0, 0>>
    And cache = {}
    And age = <<0, 0>>
    When Create(s1,"tA1")
    Then rinst becomes <<s1, "nos">>
    And shost becomes (s1 :> "p1" @@ s2 :> "nohost")
    And sst becomes (s1 :> "member" @@ s2 :> "idle")
    And pend becomes {[slot |-> 1, inst |-> s1, tok |-> "tA1"]}
    And stok becomes (s1 :> "tA1" @@ s2 :> "notok")
    And sroom becomes (s1 :> 1 @@ s2 :> 0)
    And accN becomes [tA1 |-> 1, tXA |-> 0, tP |-> 0, tH |-> 0]
    And rtok becomes <<"tA1", "notok">>
    And alone becomes <<0, -1>>
    And rst becomes <<"verifying", "free">>
    And admitted becomes {"tA1"}
    And mem becomes <<{s1}, {}>>
    And cache becomes {"tA1"}
# G30 (Error: Invariant Confined is violated.)
Feature: design counterexample (auto-generated from TLC trace)

  Scenario: G30 counterexample trace
    Given rinst = <<"nos", "nos">>
    And epoch = 0
    And shost = (s1 :> "nohost" @@ s2 :> "nohost")
    And endedI = {}
    And hend = <<0, 0>>
    And fresh = [tA1 |-> TRUE, tXA |-> TRUE, tP |-> TRUE, tH |-> TRUE]
    And sst = (s1 :> "idle" @@ s2 :> "idle")
    And pend = {}
    And why = <<"none", "none">>
    And stok = (s1 :> "notok" @@ s2 :> "notok")
    And vage = <<0, 0>>
    And sroom = (s1 :> 0 @@ s2 :> 0)
    And sreason = (s1 :> "" @@ s2 :> "")
    And empty = <<-1, -1>>
    And accN = [tA1 |-> 0, tXA |-> 0, tP |-> 0, tH |-> 0]
    And rtok = <<"notok", "notok">>
    And alone = <<-1, -1>>
    And rst = <<"free", "free">>
    And openMax = <<0, 0>>
    And claim = <<<<"nos", "nos">>, <<"nos", "nos">>>>
    And born = <<0, 0>>
    And freeN = (s1 :> 0 @@ s2 :> 0)
    And spid = (s1 :> 0 @@ s2 :> 0)
    And admitted = {}
    And mem = <<{}, {}>>
    And seen = <<0, 0>>
    And cache = {}
    And age = <<0, 0>>
    When Create(s1,"tA1")
    Then rinst becomes <<s1, "nos">>
    And shost becomes (s1 :> "p1" @@ s2 :> "nohost")
    And sst becomes (s1 :> "member" @@ s2 :> "idle")
    And pend becomes {[slot |-> 1, inst |-> s1, tok |-> "tA1"]}
    And stok becomes (s1 :> "tA1" @@ s2 :> "notok")
    And sroom becomes (s1 :> 1 @@ s2 :> 0)
    And accN becomes [tA1 |-> 1, tXA |-> 0, tP |-> 0, tH |-> 0]
    And rtok becomes <<"tA1", "notok">>
    And alone becomes <<0, -1>>
    And rst becomes <<"verifying", "free">>
    And admitted becomes {"tA1"}
    And mem becomes <<{s1}, {}>>
    And cache becomes {"tA1"}
# G31 (Error: Invariant Confined is violated.)
Feature: design counterexample (auto-generated from TLC trace)

  Scenario: G31 counterexample trace
    Given rinst = <<"nos", "nos">>
    And epoch = 0
    And shost = (s1 :> "nohost" @@ s2 :> "nohost")
    And endedI = {}
    And hend = <<0, 0>>
    And fresh = [tA1 |-> TRUE, tXA |-> TRUE, tP |-> TRUE, tH |-> TRUE]
    And sst = (s1 :> "idle" @@ s2 :> "idle")
    And pend = {}
    And why = <<"none", "none">>
    And stok = (s1 :> "notok" @@ s2 :> "notok")
    And vage = <<0, 0>>
    And sroom = (s1 :> 0 @@ s2 :> 0)
    And sreason = (s1 :> "" @@ s2 :> "")
    And empty = <<-1, -1>>
    And accN = [tA1 |-> 0, tXA |-> 0, tP |-> 0, tH |-> 0]
    And rtok = <<"notok", "notok">>
    And alone = <<-1, -1>>
    And rst = <<"free", "free">>
    And openMax = <<0, 0>>
    And claim = <<<<"nos", "nos">>, <<"nos", "nos">>>>
    And born = <<0, 0>>
    And freeN = (s1 :> 0 @@ s2 :> 0)
    And spid = (s1 :> 0 @@ s2 :> 0)
    And admitted = {}
    And mem = <<{}, {}>>
    And seen = <<0, 0>>
    And cache = {}
    And age = <<0, 0>>
    When Create(s1,"tA1")
    Then rinst becomes <<s1, "nos">>
    And shost becomes (s1 :> "p1" @@ s2 :> "nohost")
    And sst becomes (s1 :> "member" @@ s2 :> "idle")
    And pend becomes {[slot |-> 1, inst |-> s1, tok |-> "tA1"]}
    And stok becomes (s1 :> "tA1" @@ s2 :> "notok")
    And sroom becomes (s1 :> 1 @@ s2 :> 0)
    And accN becomes [tA1 |-> 1, tXA |-> 0, tP |-> 0, tH |-> 0]
    And rtok becomes <<"tA1", "notok">>
    And alone becomes <<0, -1>>
    And rst becomes <<"verifying", "free">>
    And admitted becomes {"tA1"}
    And mem becomes <<{s1}, {}>>
    And cache becomes {"tA1"}
    When ForgedRefused(s2,"tA1")
    Then sst becomes (s1 :> "member" @@ s2 :> "gone")
    And sreason becomes (s1 :> "" @@ s2 :> "refused")
    When Next
    Then endedI becomes {s1}
    And pend becomes {}
    And why becomes <<"nip05", "none">>
    And rst becomes <<"ending", "free">>
# G32 (Error: Invariant MemberConsistent is violated.)
Feature: design counterexample (auto-generated from TLC trace)

  Scenario: G32 counterexample trace
    Given rinst = <<"nos", "nos">>
    And epoch = 0
    And shost = (s1 :> "nohost" @@ s2 :> "nohost")
    And endedI = {}
    And hend = <<0, 0>>
    And fresh = [tA1 |-> TRUE, tXA |-> TRUE, tP |-> TRUE, tH |-> TRUE]
    And sst = (s1 :> "idle" @@ s2 :> "idle")
    And pend = {}
    And why = <<"none", "none">>
    And stok = (s1 :> "notok" @@ s2 :> "notok")
    And vage = <<0, 0>>
    And sroom = (s1 :> 0 @@ s2 :> 0)
    And sreason = (s1 :> "" @@ s2 :> "")
    And empty = <<-1, -1>>
    And accN = [tA1 |-> 0, tXA |-> 0, tP |-> 0, tH |-> 0]
    And rtok = <<"notok", "notok">>
    And alone = <<-1, -1>>
    And rst = <<"free", "free">>
    And openMax = <<0, 0>>
    And claim = <<<<"nos", "nos">>, <<"nos", "nos">>>>
    And born = <<0, 0>>
    And freeN = (s1 :> 0 @@ s2 :> 0)
    And spid = (s1 :> 0 @@ s2 :> 0)
    And admitted = {}
    And mem = <<{}, {}>>
    And seen = <<0, 0>>
    And cache = {}
    And age = <<0, 0>>
    When Create(s1,"tA1")
    Then rinst becomes <<s1, "nos">>
    And shost becomes (s1 :> "p1" @@ s2 :> "nohost")
    And sst becomes (s1 :> "member" @@ s2 :> "idle")
    And pend becomes {[slot |-> 1, inst |-> s1, tok |-> "tA1"]}
    And stok becomes (s1 :> "tA1" @@ s2 :> "notok")
    And sroom becomes (s1 :> 1 @@ s2 :> 0)
    And accN becomes [tA1 |-> 1, tXA |-> 0, tP |-> 0, tH |-> 0]
    And rtok becomes <<"tA1", "notok">>
    And alone becomes <<0, -1>>
    And rst becomes <<"verifying", "free">>
    And admitted becomes {"tA1"}
    And mem becomes <<{s1}, {}>>
    And cache becomes {"tA1"}
    When Next
    Then endedI becomes {s1}
    And pend becomes {}
    And why becomes <<"nip05", "none">>
    And rst becomes <<"ending", "free">>
    When CloseMember(1,s1)
    Then sst becomes (s1 :> "closing" @@ s2 :> "idle")
    And sreason becomes (s1 :> "nip05-unverified" @@ s2 :> "")
# G33 (Error: Temporal properties LifeEnds and TimeAdvances were violated.)
Feature: design counterexample (auto-generated from TLC trace)

  Scenario: G33 counterexample trace
    Given rinst = <<"nos", "nos">>
    And epoch = 0
    And shost = (s1 :> "nohost" @@ s2 :> "nohost")
    And endedI = {}
    And hend = <<0, 0>>
    And fresh = [tA1 |-> TRUE, tB |-> TRUE]
    And sst = (s1 :> "idle" @@ s2 :> "idle")
    And pend = {}
    And why = <<"none", "none">>
    And stok = (s1 :> "notok" @@ s2 :> "notok")
    And vage = <<0, 0>>
    And sroom = (s1 :> 0 @@ s2 :> 0)
    And sreason = (s1 :> "" @@ s2 :> "")
    And empty = <<-1, -1>>
    And accN = [tA1 |-> 0, tB |-> 0]
    And rtok = <<"notok", "notok">>
    And alone = <<-1, -1>>
    And rst = <<"free", "free">>
    And openMax = <<0, 0>>
    And claim = <<<<"nos", "nos">>, <<"nos", "nos">>>>
    And born = <<0, 0>>
    And freeN = (s1 :> 0 @@ s2 :> 0)
    And spid = (s1 :> 0 @@ s2 :> 0)
    And admitted = {}
    And mem = <<{}, {}>>
    And seen = <<0, 0>>
    And cache = {}
    And age = <<0, 0>>
    When Create(s2,"tA1")
    Then rinst becomes <<s2, "nos">>
    And shost becomes (s1 :> "nohost" @@ s2 :> "p1")
    And sst becomes (s1 :> "idle" @@ s2 :> "member")
    And pend becomes {[slot |-> 1, inst |-> s2, tok |-> "tA1"]}
    And stok becomes (s1 :> "notok" @@ s2 :> "tA1")
    And sroom becomes (s1 :> 0 @@ s2 :> 1)
    And accN becomes [tA1 |-> 1, tB |-> 0]
    And rtok becomes <<"tA1", "notok">>
    And alone becomes <<0, -1>>
    And rst becomes <<"verifying", "free">>
    And admitted becomes {"tA1"}
    And mem becomes <<{s2}, {}>>
    And cache becomes {"tA1"}
    When Tick
    Then vage becomes <<1, 0>>
    And alone becomes <<1, -1>>
    And age becomes <<1, 0>>
    When Next
    Then pend becomes {}
    And rst becomes <<"live", "free">>
    When Leave(s2)
    Then sst becomes (s1 :> "idle" @@ s2 :> "gone")
    And empty becomes <<0, -1>>
    And alone becomes <<-1, -1>>
    And mem becomes <<{}, {}>>
    When Tick
    Then empty becomes <<1, -1>>
    And age becomes <<2, 0>>
    When JoinOpen(s1,"A","p1")
    Then shost becomes (s1 :> "p1" @@ s2 :> "p1")
    And sst becomes (s1 :> "member" @@ s2 :> "gone")
    And sroom becomes (s1 :> 1 @@ s2 :> 1)
    And empty becomes <<-1, -1>>
    And alone becomes <<0, -1>>
    And mem becomes <<{s1}, {}>>
    When Init
    Then the state is unchanged
# G34 (Error: Temporal properties EndedMembersClosed and EndingFreed were violated.)
Feature: design counterexample (auto-generated from TLC trace)

  Scenario: G34 counterexample trace
    Given rinst = <<"nos", "nos">>
    And epoch = 0
    And shost = (s1 :> "nohost" @@ s2 :> "nohost")
    And endedI = {}
    And hend = <<0, 0>>
    And fresh = [tA1 |-> TRUE, tB |-> TRUE]
    And sst = (s1 :> "idle" @@ s2 :> "idle")
    And pend = {}
    And why = <<"none", "none">>
    And stok = (s1 :> "notok" @@ s2 :> "notok")
    And vage = <<0, 0>>
    And sroom = (s1 :> 0 @@ s2 :> 0)
    And sreason = (s1 :> "" @@ s2 :> "")
    And empty = <<-1, -1>>
    And accN = [tA1 |-> 0, tB |-> 0]
    And rtok = <<"notok", "notok">>
    And alone = <<-1, -1>>
    And rst = <<"free", "free">>
    And openMax = <<0, 0>>
    And claim = <<<<"nos", "nos">>, <<"nos", "nos">>>>
    And born = <<0, 0>>
    And freeN = (s1 :> 0 @@ s2 :> 0)
    And spid = (s1 :> 0 @@ s2 :> 0)
    And admitted = {}
    And mem = <<{}, {}>>
    And seen = <<0, 0>>
    And cache = {}
    And age = <<0, 0>>
    When Create(s1,"tA1")
    Then rinst becomes <<s1, "nos">>
    And shost becomes (s1 :> "p1" @@ s2 :> "nohost")
    And sst becomes (s1 :> "member" @@ s2 :> "idle")
    And pend becomes {[slot |-> 1, inst |-> s1, tok |-> "tA1"]}
    And stok becomes (s1 :> "tA1" @@ s2 :> "notok")
    And sroom becomes (s1 :> 1 @@ s2 :> 0)
    And accN becomes [tA1 |-> 1, tB |-> 0]
    And rtok becomes <<"tA1", "notok">>
    And alone becomes <<0, -1>>
    And rst becomes <<"verifying", "free">>
    And admitted becomes {"tA1"}
    And mem becomes <<{s1}, {}>>
    And cache becomes {"tA1"}
    When Tick
    Then vage becomes <<1, 0>>
    And alone becomes <<1, -1>>
    And age becomes <<1, 0>>
    When Next
    Then pend becomes {}
    And rst becomes <<"live", "free">>
    When JoinOpen(s2,"A","p1")
    Then shost becomes (s1 :> "p1" @@ s2 :> "p1")
    And sst becomes (s1 :> "member" @@ s2 :> "member")
    And sroom becomes (s1 :> 1 @@ s2 :> 1)
    And alone becomes <<-1, -1>>
    And mem becomes <<{s1, s2}, {}>>
    When HostEnded(1,0)
    Then endedI becomes {s1}
    And why becomes <<"host", "none">>
    And rst becomes <<"ending", "free">>
    When Tick
    Then age becomes <<2, 0>>
    When Init
    Then the state is unchanged
# G35 (Error: Invariant HostEndValid is violated.)
Feature: design counterexample (auto-generated from TLC trace)

  Scenario: G35 counterexample trace
    Given rinst = <<"nos", "nos">>
    And epoch = 0
    And shost = (s1 :> "nohost" @@ s2 :> "nohost")
    And endedI = {}
    And hend = <<0, 0>>
    And fresh = [tA1 |-> TRUE, tA2 |-> TRUE]
    And sst = (s1 :> "idle" @@ s2 :> "idle")
    And pend = {}
    And why = <<"none", "none">>
    And stok = (s1 :> "notok" @@ s2 :> "notok")
    And vage = <<0, 0>>
    And sroom = (s1 :> 0 @@ s2 :> 0)
    And sreason = (s1 :> "" @@ s2 :> "")
    And empty = <<-1, -1>>
    And accN = [tA1 |-> 0, tA2 |-> 0]
    And rtok = <<"notok", "notok">>
    And alone = <<-1, -1>>
    And rst = <<"free", "free">>
    And openMax = <<0, 0>>
    And claim = <<<<"nos", "nos">>, <<"nos", "nos">>>>
    And born = <<0, 0>>
    And freeN = (s1 :> 0 @@ s2 :> 0)
    And spid = (s1 :> 0 @@ s2 :> 0)
    And admitted = {}
    And mem = <<{}, {}>>
    And seen = <<0, 0>>
    And cache = {}
    And age = <<0, 0>>
    When Second
    Then epoch becomes 1
    When Create(s1,"tA2")
    Then rinst becomes <<s1, "nos">>
    And shost becomes (s1 :> "p1" @@ s2 :> "nohost")
    And sst becomes (s1 :> "member" @@ s2 :> "idle")
    And pend becomes {[slot |-> 1, inst |-> s1, tok |-> "tA2"]}
    And stok becomes (s1 :> "tA2" @@ s2 :> "notok")
    And sroom becomes (s1 :> 1 @@ s2 :> 0)
    And accN becomes [tA1 |-> 0, tA2 |-> 1]
    And rtok becomes <<"tA2", "notok">>
    And alone becomes <<0, -1>>
    And rst becomes <<"verifying", "free">>
    And born becomes <<1, 0>>
    And admitted becomes {"tA2"}
    And mem becomes <<{s1}, {}>>
    And cache becomes {"tA2"}
    When HostEnded(1,0)
    Then endedI becomes {s1}
    And why becomes <<"host", "none">>
    And rst becomes <<"ending", "free">>
# G36 (Error: Invariant CacheVerified is violated.)
Feature: design counterexample (auto-generated from TLC trace)

  Scenario: G36 counterexample trace
    Given rinst = <<"nos", "nos">>
    And epoch = 0
    And shost = (s1 :> "nohost" @@ s2 :> "nohost")
    And endedI = {}
    And hend = <<0, 0>>
    And fresh = [tA1 |-> TRUE, tP |-> TRUE]
    And sst = (s1 :> "idle" @@ s2 :> "idle")
    And pend = {}
    And why = <<"none", "none">>
    And stok = (s1 :> "notok" @@ s2 :> "notok")
    And vage = <<0, 0>>
    And sroom = (s1 :> 0 @@ s2 :> 0)
    And sreason = (s1 :> "" @@ s2 :> "")
    And empty = <<-1, -1>>
    And accN = [tA1 |-> 0, tP |-> 0]
    And rtok = <<"notok", "notok">>
    And alone = <<-1, -1>>
    And rst = <<"free", "free">>
    And openMax = <<0, 0>>
    And claim = <<<<"nos", "nos">>, <<"nos", "nos">>>>
    And born = <<0, 0>>
    And freeN = (s1 :> 0 @@ s2 :> 0)
    And spid = (s1 :> 0 @@ s2 :> 0)
    And admitted = {}
    And mem = <<{}, {}>>
    And seen = <<0, 0>>
    And cache = {}
    And age = <<0, 0>>
    When Create(s1,"tA1")
    Then rinst becomes <<s1, "nos">>
    And shost becomes (s1 :> "p1" @@ s2 :> "nohost")
    And sst becomes (s1 :> "member" @@ s2 :> "idle")
    And pend becomes {[slot |-> 1, inst |-> s1, tok |-> "tA1"]}
    And stok becomes (s1 :> "tA1" @@ s2 :> "notok")
    And sroom becomes (s1 :> 1 @@ s2 :> 0)
    And accN becomes [tA1 |-> 1, tP |-> 0]
    And rtok becomes <<"tA1", "notok">>
    And alone becomes <<0, -1>>
    And rst becomes <<"verifying", "free">>
    And admitted becomes {"tA1"}
    And mem becomes <<{s1}, {}>>
    And cache becomes {"tA1"}
    When CreateRefused(s2,"tP")
    Then sst becomes (s1 :> "member" @@ s2 :> "gone")
    And sreason becomes (s1 :> "" @@ s2 :> "refused")
    And cache becomes {"tA1", "tP"}
# G37 (Error: Invariant CacheVerified is violated.)
Feature: design counterexample (auto-generated from TLC trace)

  Scenario: G37 counterexample trace
    Given rinst = <<"nos", "nos">>
    And epoch = 0
    And shost = (s1 :> "nohost" @@ s2 :> "nohost")
    And endedI = {}
    And hend = <<0, 0>>
    And fresh = [tB |-> TRUE, tJ |-> TRUE, tXB |-> TRUE]
    And sst = (s1 :> "idle" @@ s2 :> "idle")
    And pend = {}
    And why = <<"none", "none">>
    And stok = (s1 :> "notok" @@ s2 :> "notok")
    And vage = <<0, 0>>
    And sroom = (s1 :> 0 @@ s2 :> 0)
    And sreason = (s1 :> "" @@ s2 :> "")
    And empty = <<-1, -1>>
    And accN = [tB |-> 0, tJ |-> 0, tXB |-> 0]
    And rtok = <<"notok", "notok">>
    And alone = <<-1, -1>>
    And rst = <<"free", "free">>
    And openMax = <<0, 0>>
    And claim = <<<<"nos", "nos">>, <<"nos", "nos">>>>
    And born = <<0, 0>>
    And freeN = (s1 :> 0 @@ s2 :> 0)
    And spid = (s1 :> 0 @@ s2 :> 0)
    And admitted = {}
    And mem = <<{}, {}>>
    And seen = <<0, 0>>
    And cache = {}
    And age = <<0, 0>>
    When JoinTokRefused(s1,"tJ")
    Then sst becomes (s1 :> "gone" @@ s2 :> "idle")
    And sreason becomes (s1 :> "refused" @@ s2 :> "")
    And cache becomes {"tJ"}
# G38 (Error: Invariant VerifyingHasRequest is violated.)
Feature: design counterexample (auto-generated from TLC trace)

  Scenario: G38 counterexample trace
    Given rinst = <<"nos", "nos">>
    And epoch = 0
    And shost = (s1 :> "nohost" @@ s2 :> "nohost")
    And endedI = {}
    And hend = <<0, 0>>
    And fresh = [tA1 |-> TRUE, tXA |-> TRUE, tP |-> TRUE, tH |-> TRUE]
    And sst = (s1 :> "idle" @@ s2 :> "idle")
    And pend = {}
    And why = <<"none", "none">>
    And stok = (s1 :> "notok" @@ s2 :> "notok")
    And vage = <<0, 0>>
    And sroom = (s1 :> 0 @@ s2 :> 0)
    And sreason = (s1 :> "" @@ s2 :> "")
    And empty = <<-1, -1>>
    And accN = [tA1 |-> 0, tXA |-> 0, tP |-> 0, tH |-> 0]
    And rtok = <<"notok", "notok">>
    And alone = <<-1, -1>>
    And rst = <<"free", "free">>
    And openMax = <<0, 0>>
    And claim = <<<<"nos", "nos">>, <<"nos", "nos">>>>
    And born = <<0, 0>>
    And freeN = (s1 :> 0 @@ s2 :> 0)
    And spid = (s1 :> 0 @@ s2 :> 0)
    And admitted = {}
    And mem = <<{}, {}>>
    And seen = <<0, 0>>
    And cache = {}
    And age = <<0, 0>>
    When Create(s1,"tA1")
    Then rinst becomes <<s1, "nos">>
    And shost becomes (s1 :> "p1" @@ s2 :> "nohost")
    And sst becomes (s1 :> "member" @@ s2 :> "idle")
    And stok becomes (s1 :> "tA1" @@ s2 :> "notok")
    And sroom becomes (s1 :> 1 @@ s2 :> 0)
    And accN becomes [tA1 |-> 1, tXA |-> 0, tP |-> 0, tH |-> 0]
    And rtok becomes <<"tA1", "notok">>
    And alone becomes <<0, -1>>
    And rst becomes <<"verifying", "free">>
    And admitted becomes {"tA1"}
    And mem becomes <<{s1}, {}>>
    And cache becomes {"tA1"}
# G39 (Error: Invariant HostEndValid is violated.)
Feature: design counterexample (auto-generated from TLC trace)

  Scenario: G39 counterexample trace
    Given rinst = <<"nos", "nos">>
    And epoch = 0
    And shost = (s1 :> "nohost" @@ s2 :> "nohost")
    And endedI = {}
    And hend = <<0, 0>>
    And fresh = [tA1 |-> TRUE, tA2 |-> TRUE]
    And sst = (s1 :> "idle" @@ s2 :> "idle")
    And pend = {}
    And why = <<"none", "none">>
    And stok = (s1 :> "notok" @@ s2 :> "notok")
    And vage = <<0, 0>>
    And sroom = (s1 :> 0 @@ s2 :> 0)
    And sreason = (s1 :> "" @@ s2 :> "")
    And empty = <<-1, -1>>
    And accN = [tA1 |-> 0, tA2 |-> 0]
    And rtok = <<"notok", "notok">>
    And alone = <<-1, -1>>
    And rst = <<"free", "free">>
    And openMax = <<0, 0>>
    And claim = <<<<"nos", "nos">>, <<"nos", "nos">>>>
    And born = <<0, 0>>
    And freeN = (s1 :> 0 @@ s2 :> 0)
    And spid = (s1 :> 0 @@ s2 :> 0)
    And admitted = {}
    And mem = <<{}, {}>>
    And seen = <<0, 0>>
    And cache = {}
    And age = <<0, 0>>
    When Create(s1,"tA1")
    Then rinst becomes <<s1, "nos">>
    And shost becomes (s1 :> "p1" @@ s2 :> "nohost")
    And sst becomes (s1 :> "member" @@ s2 :> "idle")
    And pend becomes {[slot |-> 1, inst |-> s1, tok |-> "tA1"]}
    And stok becomes (s1 :> "tA1" @@ s2 :> "notok")
    And sroom becomes (s1 :> 1 @@ s2 :> 0)
    And accN becomes [tA1 |-> 1, tA2 |-> 0]
    And rtok becomes <<"tA1", "notok">>
    And alone becomes <<0, -1>>
    And rst becomes <<"verifying", "free">>
    And admitted becomes {"tA1"}
    And mem becomes <<{s1}, {}>>
    And cache becomes {"tA1"}
    When HostOpenSeen(1,1)
    Then openMax becomes <<1, 0>>
    When HostEnded(1,0)
    Then endedI becomes {s1}
    And why becomes <<"host", "none">>
    And rst becomes <<"ending", "free">>
# G40 (Error: Temporal property AloneEnds was violated.)
Feature: design counterexample (auto-generated from TLC trace)

  Scenario: G40 counterexample trace
    Given rinst = <<"nos", "nos">>
    And epoch = 0
    And shost = (s1 :> "nohost" @@ s2 :> "nohost")
    And endedI = {}
    And hend = <<0, 0>>
    And fresh = [tA1 |-> TRUE, tB |-> TRUE]
    And sst = (s1 :> "idle" @@ s2 :> "idle")
    And pend = {}
    And why = <<"none", "none">>
    And stok = (s1 :> "notok" @@ s2 :> "notok")
    And vage = <<0, 0>>
    And sroom = (s1 :> 0 @@ s2 :> 0)
    And sreason = (s1 :> "" @@ s2 :> "")
    And empty = <<-1, -1>>
    And accN = [tA1 |-> 0, tB |-> 0]
    And rtok = <<"notok", "notok">>
    And alone = <<-1, -1>>
    And rst = <<"free", "free">>
    And openMax = <<0, 0>>
    And claim = <<<<"nos", "nos">>, <<"nos", "nos">>>>
    And born = <<0, 0>>
    And freeN = (s1 :> 0 @@ s2 :> 0)
    And spid = (s1 :> 0 @@ s2 :> 0)
    And admitted = {}
    And mem = <<{}, {}>>
    And seen = <<0, 0>>
    And cache = {}
    And age = <<0, 0>>
    When Create(s1,"tA1")
    Then rinst becomes <<s1, "nos">>
    And shost becomes (s1 :> "p1" @@ s2 :> "nohost")
    And sst becomes (s1 :> "member" @@ s2 :> "idle")
    And pend becomes {[slot |-> 1, inst |-> s1, tok |-> "tA1"]}
    And stok becomes (s1 :> "tA1" @@ s2 :> "notok")
    And sroom becomes (s1 :> 1 @@ s2 :> 0)
    And accN becomes [tA1 |-> 1, tB |-> 0]
    And rtok becomes <<"tA1", "notok">>
    And alone becomes <<0, -1>>
    And rst becomes <<"verifying", "free">>
    And admitted becomes {"tA1"}
    And mem becomes <<{s1}, {}>>
    And cache becomes {"tA1"}
    When Tick
    Then vage becomes <<1, 0>>
    And alone becomes <<1, -1>>
    And age becomes <<1, 0>>
    When ForgedRefused(s2,"tA1")
    Then sst becomes (s1 :> "member" @@ s2 :> "gone")
    And sreason becomes (s1 :> "" @@ s2 :> "refused")
    When Next
    Then pend becomes {}
    And rst becomes <<"live", "free">>
    When Init
    Then the state is unchanged
# G41 (Error: Temporal property EmptyEnds was violated.)
Feature: design counterexample (auto-generated from TLC trace)

  Scenario: G41 counterexample trace
    Given rinst = <<"nos", "nos">>
    And epoch = 0
    And shost = (s1 :> "nohost" @@ s2 :> "nohost")
    And endedI = {}
    And hend = <<0, 0>>
    And fresh = [tA1 |-> TRUE, tB |-> TRUE]
    And sst = (s1 :> "idle" @@ s2 :> "idle")
    And pend = {}
    And why = <<"none", "none">>
    And stok = (s1 :> "notok" @@ s2 :> "notok")
    And vage = <<0, 0>>
    And sroom = (s1 :> 0 @@ s2 :> 0)
    And sreason = (s1 :> "" @@ s2 :> "")
    And empty = <<-1, -1>>
    And accN = [tA1 |-> 0, tB |-> 0]
    And rtok = <<"notok", "notok">>
    And alone = <<-1, -1>>
    And rst = <<"free", "free">>
    And openMax = <<0, 0>>
    And claim = <<<<"nos", "nos">>, <<"nos", "nos">>>>
    And born = <<0, 0>>
    And freeN = (s1 :> 0 @@ s2 :> 0)
    And spid = (s1 :> 0 @@ s2 :> 0)
    And admitted = {}
    And mem = <<{}, {}>>
    And seen = <<0, 0>>
    And cache = {}
    And age = <<0, 0>>
    When Create(s1,"tA1")
    Then rinst becomes <<s1, "nos">>
    And shost becomes (s1 :> "p1" @@ s2 :> "nohost")
    And sst becomes (s1 :> "member" @@ s2 :> "idle")
    And pend becomes {[slot |-> 1, inst |-> s1, tok |-> "tA1"]}
    And stok becomes (s1 :> "tA1" @@ s2 :> "notok")
    And sroom becomes (s1 :> 1 @@ s2 :> 0)
    And accN becomes [tA1 |-> 1, tB |-> 0]
    And rtok becomes <<"tA1", "notok">>
    And alone becomes <<0, -1>>
    And rst becomes <<"verifying", "free">>
    And admitted becomes {"tA1"}
    And mem becomes <<{s1}, {}>>
    And cache becomes {"tA1"}
    When Leave(s1)
    Then sst becomes (s1 :> "gone" @@ s2 :> "idle")
    And empty becomes <<0, -1>>
    And alone becomes <<-1, -1>>
    And mem becomes <<{}, {}>>
    When Tick
    Then vage becomes <<1, 0>>
    And empty becomes <<1, -1>>
    And age becomes <<1, 0>>
    When ForgedRefused(s2,"tA1")
    Then sst becomes (s1 :> "gone" @@ s2 :> "gone")
    And sreason becomes (s1 :> "" @@ s2 :> "refused")
    When Next
    Then pend becomes {}
    And rst becomes <<"live", "free">>
    When Init
    Then the state is unchanged
# G42 (Error: Invariant MemberConsistent is violated.)
Feature: design counterexample (auto-generated from TLC trace)

  Scenario: G42 counterexample trace
    Given rinst = <<"nos">>
    And epoch = 0
    And shost = (s1 :> "nohost" @@ s2 :> "nohost")
    And endedI = {}
    And hend = <<0>>
    And fresh = [tA1 |-> TRUE, tB |-> TRUE]
    And sst = (s1 :> "idle" @@ s2 :> "idle")
    And pend = {}
    And why = <<"none">>
    And stok = (s1 :> "notok" @@ s2 :> "notok")
    And vage = <<0>>
    And sroom = (s1 :> 0 @@ s2 :> 0)
    And sreason = (s1 :> "" @@ s2 :> "")
    And empty = <<-1>>
    And accN = [tA1 |-> 0, tB |-> 0]
    And rtok = <<"notok">>
    And alone = <<-1>>
    And rst = <<"free">>
    And openMax = <<0>>
    And claim = <<<<"nos", "nos">>>>
    And born = <<0>>
    And freeN = (s1 :> 0 @@ s2 :> 0)
    And spid = (s1 :> 0 @@ s2 :> 0)
    And admitted = {}
    And mem = <<{}>>
    And seen = <<0>>
    And cache = {}
    And age = <<0>>
    When Create(s1,"tA1")
    Then rinst becomes <<s1>>
    And shost becomes (s1 :> "p1" @@ s2 :> "nohost")
    And sst becomes (s1 :> "member" @@ s2 :> "idle")
    And pend becomes {[slot |-> 1, inst |-> s1, tok |-> "tA1"]}
    And stok becomes (s1 :> "tA1" @@ s2 :> "notok")
    And sroom becomes (s1 :> 1 @@ s2 :> 0)
    And accN becomes [tA1 |-> 1, tB |-> 0]
    And rtok becomes <<"tA1">>
    And alone becomes <<0>>
    And rst becomes <<"verifying">>
    And admitted becomes {"tA1"}
    And mem becomes <<{s1}>>
    And cache becomes {"tA1"}
    When Create(s2,"tB")
    Then rinst becomes <<s2>>
    And shost becomes (s1 :> "p1" @@ s2 :> "p2")
    And sst becomes (s1 :> "member" @@ s2 :> "member")
    And pend becomes { [slot |-> 1, inst |-> s1, tok |-> "tA1"],
    And stok becomes (s1 :> "tA1" @@ s2 :> "tB")
    And sroom becomes (s1 :> 1 @@ s2 :> 1)
    And accN becomes [tA1 |-> 1, tB |-> 1]
    And rtok becomes <<"tB">>
    And admitted becomes {"tA1", "tB"}
    And mem becomes <<{s2}>>
    And cache becomes {"tA1", "tB"}
# G43 (Error: Action property TimeWaitsForDueEnds is violated.)
Feature: design counterexample (auto-generated from TLC trace)

  Scenario: G43 counterexample trace
    Given rinst = <<"nos", "nos">>
    And epoch = 0
    And shost = (s1 :> "nohost" @@ s2 :> "nohost")
    And endedI = {}
    And hend = <<0, 0>>
    And fresh = [tA1 |-> TRUE, tXA |-> TRUE, tP |-> TRUE, tH |-> TRUE]
    And sst = (s1 :> "idle" @@ s2 :> "idle")
    And pend = {}
    And why = <<"none", "none">>
    And stok = (s1 :> "notok" @@ s2 :> "notok")
    And vage = <<0, 0>>
    And sroom = (s1 :> 0 @@ s2 :> 0)
    And sreason = (s1 :> "" @@ s2 :> "")
    And empty = <<-1, -1>>
    And accN = [tA1 |-> 0, tXA |-> 0, tP |-> 0, tH |-> 0]
    And rtok = <<"notok", "notok">>
    And alone = <<-1, -1>>
    And rst = <<"free", "free">>
    And openMax = <<0, 0>>
    And claim = <<<<"nos", "nos">>, <<"nos", "nos">>>>
    And born = <<0, 0>>
    And freeN = (s1 :> 0 @@ s2 :> 0)
    And spid = (s1 :> 0 @@ s2 :> 0)
    And admitted = {}
    And mem = <<{}, {}>>
    And seen = <<0, 0>>
    And cache = {}
    And age = <<0, 0>>
    When Create(s1,"tA1")
    Then rinst becomes <<s1, "nos">>
    And shost becomes (s1 :> "p1" @@ s2 :> "nohost")
    And sst becomes (s1 :> "member" @@ s2 :> "idle")
    And pend becomes {[slot |-> 1, inst |-> s1, tok |-> "tA1"]}
    And stok becomes (s1 :> "tA1" @@ s2 :> "notok")
    And sroom becomes (s1 :> 1 @@ s2 :> 0)
    And accN becomes [tA1 |-> 1, tXA |-> 0, tP |-> 0, tH |-> 0]
    And rtok becomes <<"tA1", "notok">>
    And alone becomes <<0, -1>>
    And rst becomes <<"verifying", "free">>
    And admitted becomes {"tA1"}
    And mem becomes <<{s1}, {}>>
    And cache becomes {"tA1"}
    When ForgedRefused(s2,"tA1")
    Then sst becomes (s1 :> "member" @@ s2 :> "gone")
    And sreason becomes (s1 :> "" @@ s2 :> "refused")
    When Tick
    Then vage becomes <<1, 0>>
    And alone becomes <<1, -1>>
    And age becomes <<1, 0>>
    When Tick
    Then age becomes <<2, 0>>
