use super::VMState;
use crate::error::VmResult;
use crate::mpc_values::share_object;
use crate::mpc_values::{avss_object, clear_share_input};
use crate::net::curve::fixed_point_float_to_i64;
use crate::net::mpc_engine::SecretBinaryOp;
use stoffel_vm_types::core_types::{ClearShareValue, ShareData, ShareType, Value};

impl VMState {
    pub(crate) fn extract_share_data(&mut self, value: &Value) -> VmResult<(ShareType, ShareData)> {
        Ok(share_object::extract_share_data(
            self.table_memory.as_mut(),
            value,
        )?)
    }

    /// Normalize an operand for arithmetic ops: secret shares are stored in
    /// registers as object handles (`Share.from_clear*`, share-method results),
    /// but the arithmetic ops operate on `Value::Share`. Unwrap a share object
    /// into its `Value::Share`; leave any other value (including a raw
    /// `Value::Share`) untouched. This lets `*`, `/`, `+`, `-` work on shares
    /// regardless of how they were produced.
    pub(crate) fn unwrap_share_value_for_arith(&mut self, value: Value) -> VmResult<Value> {
        if share_object::is_share_object(self.table_memory.as_mut(), &value) {
            let (share_type, share_data) = self.extract_share_data(&value)?;
            Ok(Value::Share(share_type, share_data))
        } else {
            Ok(value)
        }
    }

    pub(crate) fn extract_matching_share_pair(
        &mut self,
        left: &Value,
        right: &Value,
        context: &'static str,
    ) -> VmResult<(ShareType, ShareData, ShareData)> {
        let pair = share_object::extract_matching_share_pair(
            self.table_memory.as_mut(),
            left,
            right,
            context,
        )?;

        Ok((pair.share_type, pair.left_data, pair.right_data))
    }

    pub(crate) fn extract_secret_binary_operands(
        &mut self,
        op: SecretBinaryOp,
        left: &Value,
        right: &Value,
    ) -> VmResult<(ShareType, ShareData, ShareData)> {
        if op.is_predicate() {
            let is_clear = |value: &Value| {
                matches!(
                    value,
                    Value::Float(_)
                        | Value::I8(_)
                        | Value::I16(_)
                        | Value::I32(_)
                        | Value::I64(_)
                        | Value::U8(_)
                        | Value::U16(_)
                        | Value::U32(_)
                        | Value::U64(_)
                )
            };
            let clear_on_left = is_clear(left);
            if clear_on_left || is_clear(right) {
                let (clear, share) = if clear_on_left {
                    (left, right)
                } else {
                    (right, left)
                };
                let (ty, data) = self.extract_share_data(share)?;
                let ShareType::SecretFixedPoint { precision } = ty else {
                    return Err("A mixed secret comparison requires a fixed-point share".into());
                };
                let input = clear_share_input(clear, Some(ty))?;
                if let ClearShareValue::FixedPoint(value) = input.value() {
                    let scaled = fixed_point_float_to_i64(precision, value)
                        .map_err(|err| err.to_string())?;
                    if precision.total_bits() < i64::BITS as usize {
                        let bound = 1i64 << (precision.total_bits() - 1);
                        if !(-bound..bound).contains(&scaled) {
                            return Err(
                                "Clear comparison operand is outside the share's fixed-point range"
                                    .into(),
                            );
                        }
                    }
                }
                let constant = self.input_share_data(input)?;
                return Ok(if clear_on_left {
                    (ty, constant, data)
                } else {
                    (ty, data, constant)
                });
            }
        }
        self.extract_matching_share_pair(left, right, op.function_name())
    }

    pub(crate) fn extract_homogeneous_share_array(
        &mut self,
        value: &Value,
        context: &'static str,
    ) -> VmResult<Option<(ShareType, Vec<ShareData>)>> {
        Ok(share_object::extract_homogeneous_share_array(
            self.table_memory.as_mut(),
            value,
            context,
        )?)
    }

    pub(crate) fn extract_share_or_scalar_array(
        &mut self,
        value: &Value,
        context: &'static str,
    ) -> VmResult<Vec<share_object::ShareOrScalar>> {
        Ok(share_object::extract_share_or_scalar_array(
            self.table_memory.as_mut(),
            value,
            context,
        )?)
    }

    pub(crate) fn share_type(&mut self, value: &Value) -> VmResult<ShareType> {
        Ok(share_object::get_share_type(
            self.table_memory.as_mut(),
            value,
        )?)
    }

    pub(crate) fn share_party_id(&mut self, value: &Value) -> VmResult<Option<usize>> {
        Ok(share_object::get_party_id(
            self.table_memory.as_mut(),
            value,
        )?)
    }

    pub(crate) fn create_share_object_value(
        &mut self,
        share_type: ShareType,
        share_data: ShareData,
        party_id: usize,
    ) -> VmResult<Value> {
        let object_ref = share_object::create_share_object_ref(
            self.table_memory.as_mut(),
            share_type,
            share_data,
            party_id,
        )?;
        Ok(Value::from(object_ref))
    }
    pub(crate) fn create_avss_share_object_value(
        &mut self,
        key_name: &str,
        share_data: Vec<u8>,
        commitment_bytes: Vec<Vec<u8>>,
        party_id: usize,
    ) -> VmResult<Value> {
        let object_ref = avss_object::create_avss_share_object_ref(
            self.table_memory.as_mut(),
            key_name,
            share_data,
            commitment_bytes,
            party_id,
        )?;
        Ok(Value::from(object_ref))
    }
    pub(crate) fn is_avss_share_object(&mut self, value: &Value) -> bool {
        avss_object::is_avss_share_object(self.table_memory.as_mut(), value)
    }
    pub(crate) fn avss_commitment(&mut self, value: &Value, index: usize) -> VmResult<Vec<u8>> {
        Ok(avss_object::get_commitment(
            self.table_memory.as_mut(),
            value,
            index,
        )?)
    }
    pub(crate) fn avss_key_name(&mut self, value: &Value) -> VmResult<String> {
        Ok(avss_object::get_key_name(
            self.table_memory.as_mut(),
            value,
        )?)
    }
    pub(crate) fn avss_commitment_count(&mut self, value: &Value) -> VmResult<usize> {
        Ok(avss_object::get_commitment_count(
            self.table_memory.as_mut(),
            value,
        )?)
    }
}
