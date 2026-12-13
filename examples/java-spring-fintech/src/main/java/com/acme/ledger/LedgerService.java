package com.acme.ledger;

import java.math.BigDecimal;
import java.time.Clock;
import java.time.Instant;
import java.util.Objects;

public final class LedgerService {
    private final Clock clock;

    public LedgerService(Clock clock) {
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    public record LedgerEntry(String accountId, BigDecimal amountUsd, Instant bookedAt) {}

    public LedgerEntry postCredit(String accountId, long cents) {
        if (cents <= 0L) {
            throw new IllegalArgumentException("credit cents must be positive");
        }
        BigDecimal amount = BigDecimal.valueOf(cents, 2);
        return new LedgerEntry(accountId, amount, Instant.now(clock));
    }
}
