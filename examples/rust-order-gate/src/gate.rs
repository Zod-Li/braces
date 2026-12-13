use crate::contracts::{OrderEnvelope, OrderStatus};

pub fn reserve_order_qty(order: &mut OrderEnvelope, qty: u64) -> Result<(), &'static str> {
    if order.status == OrderStatus::Closed {
        return Err("cannot reserve on closed order");
    }
    let next_reserved = order
        .reserved_qty
        .checked_add(qty)
        .ok_or("reserved overflow")?;
    let total = next_reserved
        .checked_add(order.filled_qty)
        .ok_or("total qty overflow")?;
    if total > order.approved_qty_cap {
        return Err("exceeds approved_qty_cap");
    }
    order.reserved_qty = next_reserved;
    order.status = OrderStatus::Reserved;
    Ok(())
}
