---- MODULE OrderReservation ----
EXTENDS Naturals, TLC

CONSTANT MaxQtyCap

VARIABLES status, reserved_qty, filled_qty, approved_qty_cap, broker_terminal_ack_seen

vars == <<status, reserved_qty, filled_qty, approved_qty_cap, broker_terminal_ack_seen>>

Init ==
  /\ status = "OPEN"
  /\ reserved_qty = 0
  /\ filled_qty = 0
  /\ approved_qty_cap = MaxQtyCap
  /\ broker_terminal_ack_seen = FALSE

Reserve ==
  /\ status = "OPEN"
  /\ reserved_qty + 5 + filled_qty <= approved_qty_cap
  /\ status' = "RESERVED"
  /\ reserved_qty' = reserved_qty + 5
  /\ UNCHANGED <<filled_qty, approved_qty_cap, broker_terminal_ack_seen>>

Fill ==
  /\ status = "RESERVED"
  /\ reserved_qty >= 5
  /\ reserved_qty' = reserved_qty - 5
  /\ filled_qty' = filled_qty + 5
  /\ UNCHANGED <<status, approved_qty_cap, broker_terminal_ack_seen>>

BrokerAckClose ==
  /\ status = "RESERVED"
  /\ status' = "CLOSED"
  /\ broker_terminal_ack_seen' = TRUE
  /\ UNCHANGED <<reserved_qty, filled_qty, approved_qty_cap>>

UnackedBuggyClose ==
  /\ status = "RESERVED"
  /\ status' = "CLOSED"
  /\ UNCHANGED <<reserved_qty, filled_qty, approved_qty_cap, broker_terminal_ack_seen>>

Next == Reserve \/ Fill \/ BrokerAckClose

NextWithBuggyClose == Next \/ UnackedBuggyClose

NoOverReservation ==
  /\ reserved_qty >= 0
  /\ filled_qty >= 0
  /\ reserved_qty + filled_qty <= approved_qty_cap

NeverCloseWithoutBrokerAck ==
  (status = "CLOSED") => broker_terminal_ack_seen
====
