#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrderStatus {
    Open,
    Reserved,
    Closed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrderEnvelope {
    pub symbol: String,
    pub status: OrderStatus,
    pub approved_qty_cap: u64,
    pub reserved_qty: u64,
    pub filled_qty: u64,
    pub broker_terminal_ack_seen: bool,
}
