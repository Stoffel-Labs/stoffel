//! Interactive operations on two secret shares beyond multiplication.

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
        }
    }

    /// Every operation, in registration order.
    pub const ALL: [Self; 6] = [Self::Div, Self::Lt, Self::Gt, Self::Le, Self::Ge, Self::Eq];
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
