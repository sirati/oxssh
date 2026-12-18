use super::*;

pub(super) fn read_deps(src: &mut &[u8], obj_id: u64) -> Result<Vec<u64>> {
    let count = read_u32(src)? as usize;
    if count > MAX_OBJECT_DEPS {
        return Err(RichError::TooManyDependencies {
            count,
            max: MAX_OBJECT_DEPS,
        });
    }
    let byte_need = count.checked_mul(8).ok_or(RichError::TooManyDependencies {
        count,
        max: MAX_OBJECT_DEPS,
    })?;
    ensure_remaining(src, byte_need)?;
    let mut deps = Vec::with_capacity(count);
    for _ in 0..count {
        let dep = src.get_u64();
        if dep >= obj_id {
            return Err(RichError::InvalidDagDependency { obj_id, dep });
        }
        deps.push(dep);
    }
    Ok(deps)
}
