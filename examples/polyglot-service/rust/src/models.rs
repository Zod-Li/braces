use rust_decimal::Decimal;

pub struct OrderRecord {
    pub order_id: String,
    pub symbol: String,
    pub target_qty: Decimal,
    pub approved_cap: Option<Decimal>,
    pub valid_until_ns: i64,
}

pub struct OrderUiDto {
    pub order_id: String,
    pub symbol: String,
    pub is_active: bool,
    pub note: Option<String>,
}
