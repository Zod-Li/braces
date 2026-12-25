---- MODULE LedgerBalance ----
EXTENDS Naturals, TLC

CONSTANT MaxEntries

VARIABLES total_credits, total_debits

Init ==
  /\ total_credits = 0
  /\ total_debits = 0

PostBalanced ==
  /\ total_credits < MaxEntries
  /\ total_credits' = total_credits + 1
  /\ total_debits' = total_debits + 1

PostUnbalancedDebit ==
  /\ total_debits < MaxEntries
  /\ total_debits' = total_debits + 1
  /\ UNCHANGED total_credits

Next == PostBalanced

NextBuggy == PostBalanced \/ PostUnbalancedDebit

BalancedLedger ==
  /\ total_credits >= total_debits
  /\ total_debits >= 0
====
