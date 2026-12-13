from decimal import Decimal
from typing import Optional
from pydantic import BaseModel


class OrderRecord(BaseModel):
    order_id: str
    symbol: str
    target_qty: Decimal
    approved_cap: Optional[Decimal]
    valid_until_ns: int
