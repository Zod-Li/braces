package contracts

type OrderRecord struct {
	OrderID      string   `json:"order_id"`
	Symbol       string   `json:"symbol"`
	TargetQty    Decimal  `json:"target_qty"`
	ApprovedCap  *Decimal `json:"approved_cap"`
	ValidUntilNs int64    `json:"valid_until_ns"`
}
