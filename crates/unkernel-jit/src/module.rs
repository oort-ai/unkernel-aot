//! What a module has to look like.

use wasmparser::{
    FuncType, FuncValidatorAllocations, FunctionBody, Parser, Payload, TypeRef, ValType, ValidPayload,
    Validator, WasmFeatures,
};

use crate::{Error, MAX_MODULE};

/// Integers, floats, and what `translate` knows beyond WebAssembly 1.0.
const FEATURES: WasmFeatures =
    WasmFeatures::WASM1.union(WasmFeatures::SIGN_EXTENSION).union(WasmFeatures::SATURATING_FLOAT_TO_INT);

/// Validates the module, and returns the body of its function.
///
/// Type 0 is that of `f`. There may be others, for `call_indirect`, whose type
/// `translate` checks.
pub fn parse(module: &[u8]) -> Result<FunctionBody<'_>, Error> {
    if module.len() > MAX_MODULE {
        return Err(shape("it is too large"));
    }
    let invalid = |e: wasmparser::BinaryReaderError| Error::Module(e.to_string());
    let mut validator = Validator::new_with_features(FEATURES);
    let (mut memory, mut table, mut exported, mut body) = (false, false, false, None);
    for payload in Parser::new(0).parse_all(module) {
        let payload = payload.map_err(invalid)?;
        if let ValidPayload::Func(function, body) = validator.payload(&payload).map_err(invalid)? {
            let mut validator = function.into_validator(FuncValidatorAllocations::default());
            validator.validate(&body).map_err(invalid)?;
        }
        match payload {
            Payload::Version { .. }
            | Payload::CodeSectionStart { .. }
            | Payload::CustomSection(_)
            | Payload::End(_) => {}
            Payload::TypeSection(types) => {
                let first = types.into_iter_err_on_gc_types().next();
                if !matches!(first, Some(Ok(ty)) if is_entry(&ty)) {
                    return Err(shape("its first type is not that of `f`"));
                }
            }
            Payload::FunctionSection(functions) => {
                if !functions.into_iter().map(Result::ok).eq([Some(0)]) {
                    return Err(shape("it does not have one function, of the type of `f`"));
                }
            }
            Payload::ImportSection(imports) => {
                for import in imports.into_imports() {
                    let import = import.map_err(invalid)?;
                    match (import.module, import.name, import.ty) {
                        ("env", "memory", TypeRef::Memory(ty)) if ty.initial == 0 => memory = true,
                        ("env", "table", TypeRef::Table(ty)) if ty.initial == 0 => table = true,
                        (module, name, _) => return Err(shape(&format!("it imports {module}.{name}"))),
                    }
                }
            }
            Payload::ExportSection(exports) => {
                for export in exports {
                    let export = export.map_err(invalid)?;
                    exported |= export.name == "f" && export.index == 0;
                }
            }
            Payload::CodeSectionEntry(function) => body = Some(function),
            _ => return Err(shape("it has a section that no module of kwemu has")),
        }
    }
    match body {
        Some(body) if memory && table && exported => Ok(body),
        _ => Err(shape("it lacks an import, or the function `f`")),
    }
}

fn is_entry(ty: &FuncType) -> bool {
    ty.params() == [ValType::I64; 4] && ty.results() == [ValType::I64]
}

fn shape(why: &str) -> Error {
    Error::Module(why.to_string())
}
