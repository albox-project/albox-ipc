use crate::ident::{rust_field_ident, service_prefix, to_pascal, to_upper_snake, TypeRegistry};
use crate::schema::{ArrayItems, FieldSpec, InterfaceFile};
use crate::CodegenError;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

#[allow(clippy::too_many_arguments)]
fn emit_struct_fields(
    out: &mut String,
    aux: &mut String,
    registry: &mut TypeRegistry,
    parent_type: &str,
    ctx: &str,
    fields: &BTreeMap<String, FieldSpec>,
    indent: &str,
    is_pub: bool,
) -> Result<(), CodegenError> {
    let mut seen_idents = BTreeSet::new();
    for (name, spec) in fields {
        let field_ctx = format!("{ctx}.{name}");
        let (ident, needs_rename) = rust_field_ident(name, &field_ctx)?;
        if !seen_idents.insert(ident.clone()) {
            return Err(CodegenError::Collision(format!(
                "{field_ctx}: duplicate Rust field identifier {ident:?}"
            )));
        }
        let field_pascal = to_pascal(name, &field_ctx)?;
        let ty = resolve_field_type(
            aux,
            registry,
            &format!("{parent_type}{field_pascal}"),
            &field_ctx,
            spec,
        )?;
        let mut serde_attrs = Vec::new();
        if needs_rename {
            serde_attrs.push(format!("rename = \"{name}\""));
        }
        if !spec.required {
            serde_attrs.push("default".to_owned());
            serde_attrs.push("skip_serializing_if = \"Option::is_none\"".to_owned());
        }
        if !serde_attrs.is_empty() {
            writeln!(out, "{indent}#[serde({})]", serde_attrs.join(", ")).unwrap();
        }
        let vis = if is_pub { "pub " } else { "" };
        if spec.required {
            writeln!(out, "{indent}{vis}{ident}: {ty},").unwrap();
        } else {
            writeln!(out, "{indent}{vis}{ident}: Option<{ty}>,").unwrap();
        }
    }
    Ok(())
}

fn emit_object_struct(
    aux: &mut String,
    registry: &mut TypeRegistry,
    type_name: &str,
    ctx: &str,
    fields: &BTreeMap<String, FieldSpec>,
    deny_unknown: bool,
) -> Result<(), CodegenError> {
    registry.register(type_name, ctx)?;
    let mut body = String::new();
    emit_struct_fields(
        &mut body, aux, registry, type_name, ctx, fields, "    ", true,
    )?;
    writeln!(
        aux,
        "#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]"
    )
    .unwrap();
    if deny_unknown {
        writeln!(aux, "#[serde(deny_unknown_fields)]").unwrap();
    }
    if fields.is_empty() {
        writeln!(aux, "pub struct {type_name} {{}}\n").unwrap();
    } else {
        writeln!(aux, "pub struct {type_name} {{\n{body}}}\n").unwrap();
    }
    Ok(())
}

fn emit_discriminated_enum(
    aux: &mut String,
    registry: &mut TypeRegistry,
    enum_name: &str,
    ctx: &str,
    discriminator: &str,
    variants: &BTreeMap<String, BTreeMap<String, FieldSpec>>,
) -> Result<(), CodegenError> {
    rust_field_ident(discriminator, &format!("{ctx}.discriminator"))?;
    registry.register(enum_name, ctx)?;
    let mut body = String::new();
    let mut seen_variants = BTreeSet::new();
    for (tag, vfields) in variants {
        let vctx = format!("{ctx}<{tag}>");
        let vpascal = to_pascal(tag, &vctx)?;
        if !seen_variants.insert(vpascal.clone()) {
            return Err(CodegenError::Collision(format!(
                "{vctx}: duplicate PascalCase variant {vpascal:?} in {enum_name}"
            )));
        }
        writeln!(body, "    #[serde(rename = \"{tag}\")]").unwrap();
        if vfields.is_empty() {
            writeln!(body, "    {vpascal},").unwrap();
        } else {
            writeln!(body, "    {vpascal} {{").unwrap();
            emit_struct_fields(
                &mut body,
                aux,
                registry,
                &format!("{enum_name}{vpascal}"),
                &vctx,
                vfields,
                "        ",
                false,
            )?;
            writeln!(body, "    }},").unwrap();
        }
    }
    writeln!(
        aux,
        "#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]"
    )
    .unwrap();
    writeln!(aux, "#[serde(tag = \"{discriminator}\")]").unwrap();
    writeln!(aux, "pub enum {enum_name} {{\n{body}}}\n").unwrap();
    Ok(())
}

fn scalar_rust_type(ty: &str) -> &'static str {
    match ty {
        "string" => "String",
        "int" => "i64",
        "uint" => "u64",
        "bool" => "bool",
        "object" => "serde_json::Map<String, serde_json::Value>",
        "any" => "serde_json::Value",
        other => unreachable!("validated scalar type {other:?}"),
    }
}

fn resolve_field_type(
    aux: &mut String,
    registry: &mut TypeRegistry,
    suggested_name: &str,
    ctx: &str,
    spec: &FieldSpec,
) -> Result<String, CodegenError> {
    match spec.ty.as_str() {
        "array" => match spec.items.as_ref().expect("validated array has items") {
            ArrayItems::Scalar(s) => Ok(format!("Vec<{}>", scalar_rust_type(s))),
            ArrayItems::Object(obj) => {
                let item_name = format!("{suggested_name}Item");
                emit_object_struct(
                    aux,
                    registry,
                    &item_name,
                    &format!("{ctx}[]"),
                    &obj.fields,
                    false,
                )?;
                Ok(format!("Vec<{item_name}>"))
            }
        },
        "object" => {
            if let Some(fields) = &spec.fields {
                emit_object_struct(aux, registry, suggested_name, ctx, fields, false)?;
                Ok(suggested_name.to_owned())
            } else if let (Some(disc), Some(variants)) = (&spec.discriminator, &spec.variants) {
                emit_discriminated_enum(aux, registry, suggested_name, ctx, disc, variants)?;
                Ok(suggested_name.to_owned())
            } else {
                Ok("serde_json::Map<String, serde_json::Value>".to_owned())
            }
        }
        other => Ok(scalar_rust_type(other).to_owned()),
    }
}

fn emit_op_enum(
    out: &mut String,
    registry: &mut TypeRegistry,
    enum_name: &str,
    items: &[(String, String)],
) -> Result<(), CodegenError> {
    registry.register(enum_name, enum_name)?;
    writeln!(out, "#[derive(Debug, Clone, Copy, PartialEq, Eq)]").unwrap();
    writeln!(out, "pub enum {enum_name} {{").unwrap();
    for (_, pascal) in items {
        writeln!(out, "    {pascal},").unwrap();
    }
    writeln!(out, "}}\n").unwrap();

    writeln!(out, "impl {enum_name} {{").unwrap();
    write!(out, "    pub const ALL: &'static [Self] = &[").unwrap();
    for (i, (_, pascal)) in items.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        write!(out, "Self::{pascal}").unwrap();
    }
    writeln!(out, "];\n").unwrap();

    writeln!(out, "    pub const fn as_str(self) -> &'static str {{").unwrap();
    writeln!(out, "        match self {{").unwrap();
    for (raw, pascal) in items {
        writeln!(out, "            Self::{pascal} => \"{raw}\",").unwrap();
    }
    writeln!(out, "        }}").unwrap();
    writeln!(out, "    }}\n").unwrap();

    writeln!(out, "    pub fn parse(s: &str) -> Option<Self> {{").unwrap();
    writeln!(out, "        match s {{").unwrap();
    for (raw, pascal) in items {
        writeln!(out, "            \"{raw}\" => Some(Self::{pascal}),").unwrap();
    }
    writeln!(out, "            _ => None,").unwrap();
    writeln!(out, "        }}").unwrap();
    writeln!(out, "    }}").unwrap();
    writeln!(out, "}}\n").unwrap();
    Ok(())
}

pub(crate) fn emit_interface(iface: &InterfaceFile) -> Result<String, CodegenError> {
    let prefix = service_prefix(&iface.service)?;
    let mut registry = TypeRegistry::default();
    let mut out = String::new();
    let mut aux = String::new();

    writeln!(out, "// @generated by albox-ipc-codegen. Do not edit.\n").unwrap();
    writeln!(out, "pub const SERVICE_ID: &str = \"{}\";", iface.service).unwrap();
    writeln!(
        out,
        "pub const INTERFACE_VERSION: u32 = {};\n",
        iface.version
    )
    .unwrap();

    // Validate and collect request ops.
    let mut req_items = Vec::new();
    let mut seen_req_pascals = BTreeSet::new();
    for (op, req) in &iface.requests {
        let (ident, _) = rust_field_ident(op, &format!("requests.{op}"))?;
        if ident == "new" {
            return Err(CodegenError::Collision(format!(
                "requests.{op}: request op \"new\" collides with {prefix}Client::new"
            )));
        }
        let pascal = to_pascal(op, &format!("requests.{op}"))?;
        if !seen_req_pascals.insert(pascal.clone()) {
            return Err(CodegenError::Collision(format!(
                "requests.{op}: duplicate PascalCase op {pascal:?}"
            )));
        }
        let const_name = format!("{}_ERRORS", to_upper_snake(op));
        write!(out, "pub const {const_name}: &[&str] = &[").unwrap();
        for (i, err) in req.errors.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            write!(out, "\"{err}\"").unwrap();
        }
        writeln!(out, "];").unwrap();
        req_items.push((op.clone(), pascal));
    }
    out.push('\n');

    let op_enum = format!("{prefix}Op");
    emit_op_enum(&mut out, &mut registry, &op_enum, &req_items)?;

    // Validate and collect event ops.
    let mut ev_items = Vec::new();
    let mut seen_ev_pascals = BTreeSet::new();
    for op in iface.events.keys() {
        rust_field_ident(op, &format!("events.{op}"))?;
        let pascal = to_pascal(op, &format!("events.{op}"))?;
        if !seen_ev_pascals.insert(pascal.clone()) {
            return Err(CodegenError::Collision(format!(
                "events.{op}: duplicate PascalCase event {pascal:?}"
            )));
        }
        ev_items.push((op.clone(), pascal));
    }
    let has_events = !ev_items.is_empty();
    let event_enum = format!("{prefix}Event");
    if has_events {
        emit_op_enum(&mut out, &mut registry, &event_enum, &ev_items)?;
    }

    // Request payload & reply structs.
    for (op, pascal) in &req_items {
        let req = &iface.requests[op];
        let payload_name = format!("{pascal}Payload");
        emit_object_struct(
            &mut aux,
            &mut registry,
            &payload_name,
            &format!("requests.{op}.payload"),
            &req.payload,
            req.strict_request,
        )?;
        let reply_name = format!("{pascal}Reply");
        emit_object_struct(
            &mut aux,
            &mut registry,
            &reply_name,
            &format!("requests.{op}.reply"),
            &req.reply,
            false,
        )?;
    }

    // Event structs.
    for (op, pascal) in &ev_items {
        let ev = &iface.events[op];
        let event_struct = format!("{pascal}Event");
        registry.register(&event_struct, &format!("events.{op}"))?;
        let mut body = String::new();
        for (name, spec) in &ev.payload {
            let field_ctx = format!("events.{op}.payload.{name}");
            let (ident, needs_rename) = rust_field_ident(name, &field_ctx)?;
            let suggested = if ev.wrapped && name == "data" {
                format!("{pascal}Data")
            } else {
                let fp = to_pascal(name, &field_ctx)?;
                format!("{event_struct}{fp}")
            };
            let ty = resolve_field_type(&mut aux, &mut registry, &suggested, &field_ctx, spec)?;
            let mut serde_attrs = Vec::new();
            if needs_rename {
                serde_attrs.push(format!("rename = \"{name}\""));
            }
            if !spec.required {
                serde_attrs.push("default".to_owned());
                serde_attrs.push("skip_serializing_if = \"Option::is_none\"".to_owned());
            }
            if !serde_attrs.is_empty() {
                writeln!(body, "    #[serde({})]", serde_attrs.join(", ")).unwrap();
            }
            if spec.required {
                writeln!(body, "    pub {ident}: {ty},").unwrap();
            } else {
                writeln!(body, "    pub {ident}: Option<{ty}>,").unwrap();
            }
        }
        writeln!(
            aux,
            "#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]"
        )
        .unwrap();
        if ev.payload.is_empty() {
            writeln!(aux, "pub struct {event_struct} {{}}\n").unwrap();
        } else {
            writeln!(aux, "pub struct {event_struct} {{\n{body}}}\n").unwrap();
        }
    }

    out.push_str(&aux);

    // Parsed request enum.
    let request_enum = format!("{prefix}Request");
    registry.register(&request_enum, &request_enum)?;
    writeln!(out, "#[derive(Debug, Clone, PartialEq)]").unwrap();
    writeln!(out, "#[allow(clippy::large_enum_variant)]").unwrap();
    writeln!(out, "pub enum {request_enum} {{").unwrap();
    for (_, pascal) in &req_items {
        writeln!(out, "    {pascal}({pascal}Payload),").unwrap();
    }
    writeln!(out, "}}\n").unwrap();

    // ParseError, RequestContext, ServiceError, DispatchError.
    for name in [
        "ParseError",
        "RequestContext",
        "ServiceError",
        "DispatchError",
    ] {
        registry.register(name, name)?;
    }
    out.push_str(
        "#[derive(Debug, Clone, PartialEq, Eq)]\n\
         pub enum ParseError {\n\
             UnknownOp,\n\
             BadRequest(String),\n\
         }\n\n\
         impl std::fmt::Display for ParseError {\n\
             fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {\n\
                 match self {\n\
                     Self::UnknownOp => f.write_str(\"unknown op\"),\n\
                     Self::BadRequest(msg) => write!(f, \"bad request: {msg}\"),\n\
                 }\n\
             }\n\
         }\n\n\
         impl std::error::Error for ParseError {}\n\n",
    );

    // parse_request
    writeln!(
        out,
        "pub fn parse_request(msg: &albox_ipc::Message) -> std::result::Result<{request_enum}, ParseError> {{"
    )
    .unwrap();
    writeln!(
        out,
        "    let op = {op_enum}::parse(&msg.op).ok_or(ParseError::UnknownOp)?;"
    )
    .unwrap();
    writeln!(out, "    match op {{").unwrap();
    for (op, pascal) in &req_items {
        let req = &iface.requests[op];
        if req.strict_request {
            writeln!(out, "        {op_enum}::{pascal} => {{").unwrap();
            writeln!(out, "            if !msg.payload.is_object() {{").unwrap();
            writeln!(
                out,
                "                return Err(ParseError::BadRequest(\"expected object\".to_owned()));"
            )
            .unwrap();
            writeln!(out, "            }}").unwrap();
            writeln!(
                out,
                "            serde_json::from_value(msg.payload.clone())"
            )
            .unwrap();
            writeln!(out, "                .map({request_enum}::{pascal})").unwrap();
            writeln!(
                out,
                "                .map_err(|e| ParseError::BadRequest(e.to_string()))"
            )
            .unwrap();
            writeln!(out, "        }}").unwrap();
        } else if req.payload.is_empty() {
            writeln!(
                out,
                "        {op_enum}::{pascal} => Ok({request_enum}::{pascal}({pascal}Payload {{}})),"
            )
            .unwrap();
        } else {
            writeln!(out, "        {op_enum}::{pascal} => {{").unwrap();
            writeln!(out, "            if !msg.payload.is_object() {{").unwrap();
            writeln!(
                out,
                "                return Err(ParseError::BadRequest(\"expected object\".to_owned()));"
            )
            .unwrap();
            writeln!(out, "            }}").unwrap();
            writeln!(
                out,
                "            serde_json::from_value(msg.payload.clone())"
            )
            .unwrap();
            writeln!(out, "                .map({request_enum}::{pascal})").unwrap();
            writeln!(
                out,
                "                .map_err(|e| ParseError::BadRequest(e.to_string()))"
            )
            .unwrap();
            writeln!(out, "        }}").unwrap();
        }
    }
    writeln!(out, "    }}").unwrap();
    writeln!(out, "}}\n").unwrap();

    out.push_str(
        "#[derive(Debug, Clone, Copy, PartialEq, Eq)]\n\
         pub struct RequestContext<'a> {\n\
             pub from: &'a str,\n\
             pub msg_id: u64,\n\
         }\n\n\
         #[derive(Debug, Clone, PartialEq, Eq)]\n\
         pub struct ServiceError {\n\
             pub code: String,\n\
             pub message: String,\n\
         }\n\n\
         impl std::fmt::Display for ServiceError {\n\
             fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {\n\
                 write!(f, \"{}: {}\", self.code, self.message)\n\
             }\n\
         }\n\n\
         impl std::error::Error for ServiceError {}\n\n\
         #[derive(Debug, Clone, PartialEq, Eq)]\n\
         pub enum DispatchError {\n\
             UnknownOp,\n\
             BadRequest(String),\n\
             Service(ServiceError),\n\
         }\n\n\
         impl std::fmt::Display for DispatchError {\n\
             fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {\n\
                 match self {\n\
                     Self::UnknownOp => f.write_str(\"unknown op\"),\n\
                     Self::BadRequest(msg) => write!(f, \"bad request: {msg}\"),\n\
                     Self::Service(err) => std::fmt::Display::fmt(err, f),\n\
                 }\n\
             }\n\
         }\n\n\
         impl std::error::Error for DispatchError {}\n\n\
         impl From<ParseError> for DispatchError {\n\
             fn from(err: ParseError) -> Self {\n\
                 match err {\n\
                     ParseError::UnknownOp => Self::UnknownOp,\n\
                     ParseError::BadRequest(msg) => Self::BadRequest(msg),\n\
                 }\n\
             }\n\
         }\n\n\
         impl From<ServiceError> for DispatchError {\n\
             fn from(err: ServiceError) -> Self {\n\
                 Self::Service(err)\n\
             }\n\
         }\n\n",
    );

    // Server trait.
    let server_trait = format!("{prefix}Server");
    registry.register(&server_trait, &server_trait)?;
    writeln!(out, "pub trait {server_trait} {{").unwrap();
    for (op, pascal) in &req_items {
        let (ident, _) = rust_field_ident(op, &format!("requests.{op}"))?;
        writeln!(
            out,
            "    fn {ident}(&mut self, ctx: &RequestContext<'_>, payload: {pascal}Payload) -> std::result::Result<{pascal}Reply, ServiceError>;"
        )
        .unwrap();
    }
    writeln!(out, "}}\n").unwrap();

    // dispatch_parsed
    writeln!(
        out,
        "pub fn dispatch_parsed<S: {server_trait}>(server: &mut S, ctx: &RequestContext<'_>, req: {request_enum}) -> std::result::Result<serde_json::Value, ServiceError> {{"
    )
    .unwrap();
    writeln!(out, "    match req {{").unwrap();
    for (op, pascal) in &req_items {
        let (ident, _) = rust_field_ident(op, &format!("requests.{op}"))?;
        writeln!(out, "        {request_enum}::{pascal}(payload) => {{").unwrap();
        writeln!(
            out,
            "            let reply = server.{ident}(ctx, payload)?;"
        )
        .unwrap();
        writeln!(
            out,
            "            serde_json::to_value(reply).map_err(|e| ServiceError {{ code: \"internal\".to_owned(), message: e.to_string() }})"
        )
        .unwrap();
        writeln!(out, "        }}").unwrap();
    }
    writeln!(out, "    }}").unwrap();
    writeln!(out, "}}\n").unwrap();

    // dispatch_request
    writeln!(
        out,
        "pub fn dispatch_request<S: {server_trait}>(server: &mut S, req: &albox_ipc::Message) -> std::result::Result<serde_json::Value, DispatchError> {{"
    )
    .unwrap();
    writeln!(out, "    let parsed = parse_request(req)?;").unwrap();
    writeln!(
        out,
        "    let ctx = RequestContext {{ from: req.from.as_deref().unwrap_or(\"\"), msg_id: req.id }};"
    )
    .unwrap();
    writeln!(
        out,
        "    dispatch_parsed(server, &ctx, parsed).map_err(DispatchError::from)"
    )
    .unwrap();
    writeln!(out, "}}\n").unwrap();

    // Event emitters.
    for (op, pascal) in &ev_items {
        writeln!(
            out,
            "pub fn send_{op}(bus: &mut albox_ipc::BusClient, to: &str, event: &{pascal}Event) -> albox_ipc::Result<()> {{"
        )
        .unwrap();
        writeln!(
            out,
            "    let value = serde_json::to_value(event).map_err(|e| albox_ipc::Error::Malformed(e.to_string()))?;"
        )
        .unwrap();
        writeln!(out, "    bus.send_event(to, \"{op}\", value)").unwrap();
        writeln!(out, "}}\n").unwrap();
    }

    // Typed client.
    let client_name = format!("{prefix}Client");
    registry.register(&client_name, &client_name)?;
    writeln!(out, "pub struct {client_name}<'a> {{").unwrap();
    writeln!(out, "    bus: &'a mut albox_ipc::BusClient,").unwrap();
    writeln!(out, "}}\n").unwrap();
    writeln!(out, "impl<'a> {client_name}<'a> {{").unwrap();
    writeln!(
        out,
        "    pub fn new(bus: &'a mut albox_ipc::BusClient) -> Self {{\n        Self {{ bus }}\n    }}\n"
    )
    .unwrap();
    for (op, pascal) in &req_items {
        let (ident, _) = rust_field_ident(op, &format!("requests.{op}"))?;
        writeln!(
            out,
            "    pub fn {ident}(&mut self, payload: &{pascal}Payload, timeout: std::time::Duration) -> albox_ipc::Result<{pascal}Reply> {{"
        )
        .unwrap();
        writeln!(
            out,
            "        let value = serde_json::to_value(payload).map_err(|e| albox_ipc::Error::Malformed(e.to_string()))?;"
        )
        .unwrap();
        writeln!(
            out,
            "        let reply = self.bus.request(SERVICE_ID, \"{op}\", value, timeout)?;"
        )
        .unwrap();
        writeln!(
            out,
            "        serde_json::from_value(reply.payload).map_err(|e| albox_ipc::Error::Malformed(e.to_string()))"
        )
        .unwrap();
        writeln!(out, "    }}\n").unwrap();
    }
    writeln!(out, "}}\n").unwrap();

    // Event payload enum & parser.
    if has_events {
        let ev_payload_enum = format!("{prefix}EventPayload");
        registry.register(&ev_payload_enum, &ev_payload_enum)?;
        writeln!(out, "#[derive(Debug, Clone, PartialEq)]").unwrap();
        writeln!(out, "#[allow(clippy::large_enum_variant)]").unwrap();
        writeln!(out, "pub enum {ev_payload_enum} {{").unwrap();
        for (_, pascal) in &ev_items {
            writeln!(out, "    {pascal}({pascal}Event),").unwrap();
        }
        writeln!(out, "}}\n").unwrap();

        writeln!(
            out,
            "pub fn parse_event(msg: &albox_ipc::Message) -> Option<std::result::Result<{ev_payload_enum}, serde_json::Error>> {{"
        )
        .unwrap();
        writeln!(
            out,
            "    if msg.kind != albox_ipc::Kind::Event || msg.from.as_deref() != Some(SERVICE_ID) {{"
        )
        .unwrap();
        writeln!(out, "        return None;").unwrap();
        writeln!(out, "    }}").unwrap();
        writeln!(out, "    let op = {event_enum}::parse(&msg.op)?;").unwrap();
        writeln!(out, "    Some(match op {{").unwrap();
        for (_, pascal) in &ev_items {
            writeln!(
                out,
                "        {event_enum}::{pascal} => serde_json::from_value(msg.payload.clone()).map({ev_payload_enum}::{pascal}),"
            )
            .unwrap();
        }
        writeln!(out, "    }})").unwrap();
        writeln!(out, "}}").unwrap();
    }

    Ok(out)
}
