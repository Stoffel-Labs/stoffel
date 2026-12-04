//! Interactive operations on two secret shares beyond multiplication.

use stoffel_vm_types::core_types::ShareType;

/// An interactive binary operation on two secret shares of the same type.
///
/// Comparisons produce a secret 0/1 result with the operands' share type: an
/// integer share holds `0` or `1`, and a fixed-point share holds `0.0` or
/// `1.0`. Nothing about the operands or the result is revealed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SecretBinaryOp {
    /// Fixed-point division by a secret divisor.
    Div,
    /// `left < right`.
    Lt,
    /// `left > right`.
    Gt,
    /// `left <= right`.
    Le,
    /// `left >= right`.
    Ge,
    /// `left == right` (integer shares only).
    Eq,
    /// Compiler comparison operators produce a boolean share.
    Predicate(SecretComparison),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SecretComparison {
    Lt,
    Gt,
    Le,
    Ge,
    Eq,
}

impl SecretBinaryOp {
    /// The VM builtin method name on `Share`, e.g. `"lt"` for `Share.lt`.
    pub const fn method_name(self) -> &'static str {
        match self {
            Self::Div => "div",
            Self::Lt => "lt",
            Self::Gt => "gt",
            Self::Le => "le",
            Self::Ge => "ge",
            Self::Eq => "eq",
            Self::Predicate(SecretComparison::Lt) => "_lt",
            Self::Predicate(SecretComparison::Gt) => "_gt",
            Self::Predicate(SecretComparison::Le) => "_le",
            Self::Predicate(SecretComparison::Ge) => "_ge",
            Self::Predicate(SecretComparison::Eq) => "_eq",
        }
    }

    /// The fully qualified VM builtin name, e.g. `"Share.lt"`.
    pub const fn function_name(self) -> &'static str {
        match self {
            Self::Div => "Share.div",
            Self::Lt => "Share.lt",
            Self::Gt => "Share.gt",
            Self::Le => "Share.le",
            Self::Ge => "Share.ge",
            Self::Eq => "Share.eq",
            Self::Predicate(SecretComparison::Lt) => "Share._lt",
            Self::Predicate(SecretComparison::Gt) => "Share._gt",
            Self::Predicate(SecretComparison::Le) => "Share._le",
            Self::Predicate(SecretComparison::Ge) => "Share._ge",
            Self::Predicate(SecretComparison::Eq) => "Share._eq",
        }
    }

    pub(crate) const fn is_predicate(self) -> bool {
        matches!(self, Self::Predicate(_))
    }

    pub(crate) fn result_type(self, operands: ShareType) -> ShareType {
        if self.is_predicate() {
            ShareType::boolean()
        } else {
            operands
        }
    }

    /// Every operation, in registration order.
    pub const ALL: [Self; 11] = [
        Self::Div,
        Self::Lt,
        Self::Gt,
        Self::Le,
        Self::Ge,
        Self::Eq,
        Self::Predicate(SecretComparison::Lt),
        Self::Predicate(SecretComparison::Gt),
        Self::Predicate(SecretComparison::Le),
        Self::Predicate(SecretComparison::Ge),
        Self::Predicate(SecretComparison::Eq),
    ];
}

#[cfg(test)]
mod tests {
    use super::SecretBinaryOp;

    #[test]
    fn function_names_are_share_methods() {
        for op in SecretBinaryOp::ALL {
            assert_eq!(
                op.function_name(),
                format!("Share.{}", op.method_name()),
                "{op:?}"
            );
        }
    }
}
