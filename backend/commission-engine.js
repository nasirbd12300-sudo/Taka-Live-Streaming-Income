/**
 * Illustrative ten-level commission calculator.
 * Input base must be the verified eligible commission base from a completed
 * genuine product/service sale, after refunds, tax, payment fees and costs
 * defined by the approved plan.
 *
 * This function does not write to a database or move money.
 */
const DEFAULT_RATES = [10, 5, 3, 2, 1.5, 1, 0.75, 0.5, 0.25, 0.25];

function calculateTenLevelCommissions({
  eligibleBase,
  currency,
  uplineUserIds,
  rates = DEFAULT_RATES
}) {
  if (!Number.isFinite(eligibleBase) || eligibleBase < 0) {
    throw new Error("eligibleBase must be a non-negative number");
  }
  if (!currency || typeof currency !== "string") {
    throw new Error("currency is required");
  }
  if (!Array.isArray(uplineUserIds)) {
    throw new Error("uplineUserIds must be an array");
  }
  if (!Array.isArray(rates) || rates.length !== 10) {
    throw new Error("Exactly ten level rates are required");
  }

  const totalRate = rates.reduce((sum, rate) => {
    if (!Number.isFinite(rate) || rate < 0) {
      throw new Error("Rates must be non-negative numbers");
    }
    return sum + rate;
  }, 0);

  if (totalRate > 25) {
    throw new Error("Example safety cap exceeded: total rate must be <= 25%");
  }

  return rates.slice(0, 10).flatMap((rate, index) => {
    const beneficiaryUserId = uplineUserIds[index];
    if (!beneficiaryUserId || rate === 0) return [];
    return [{
      beneficiaryUserId,
      level: index + 1,
      currency,
      ratePercent: rate,
      amount: Number((eligibleBase * rate / 100).toFixed(2))
    }];
  });
}

module.exports = { calculateTenLevelCommissions, DEFAULT_RATES };
