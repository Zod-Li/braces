CREATE TABLE IF NOT EXISTS order_records (
    order_id          VARCHAR(64) PRIMARY KEY,
    symbol            VARCHAR(16) NOT NULL,
    target_qty        NUMERIC(20, 4) NOT NULL,
    approved_cap      NUMERIC(20, 4),
    valid_until_ns    BIGINT NOT NULL
);
