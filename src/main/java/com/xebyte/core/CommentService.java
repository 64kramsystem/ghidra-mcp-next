package com.xebyte.core;

import com.google.gson.JsonArray;
import com.google.gson.JsonNull;
import com.google.gson.JsonObject;
import com.google.gson.JsonPrimitive;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/** Read and replace any exact-address listing comment. */
public final class CommentService {

    private static final String COMMENT_TYPE_SCHEMA =
        "{\"type\":\"string\",\"enum\":[\"plate\",\"pre\",\"eol\","
            + "\"post\",\"repeatable\"]}";
    private static final String COMMENTS_SCHEMA =
        "{\"type\":\"array\",\"minItems\":1,\"items\":{"
            + "\"type\":\"object\",\"additionalProperties\":false,\"properties\":{"
            + "\"address\":{\"type\":\"string\"},\"comment_type\":" + COMMENT_TYPE_SCHEMA
            + ",\"comment\":{\"type\":\"string\"}},"
            + "\"required\":[\"address\",\"comment_type\",\"comment\"]}}";

    private final ProgramProvider programs;
    private final ThreadingStrategy threading;
    private final AddressCommentCore comments = new AddressCommentCore();

    public CommentService(
            ProgramProvider programs, ThreadingStrategy threading) {
        this.programs = programs;
        this.threading = threading;
    }

    @McpTool(
        path = "/get_comment",
        description = "Get all five listing comment kinds at an exact address"
    )
    public Response getComment(
            @Param(value = "address")
                String addressText,
            @Param(
                value = "program",
                description = "Target program name",
                defaultValue = "")
                String programName) {
        ServiceUtils.ProgramOrError resolved =
            ServiceUtils.getProgramOrError(programs, programName);
        if (resolved.hasError()) {
            return resolved.error();
        }
        Program program = resolved.program();
        Address address = ServiceUtils.parseAddress(program, addressText);
        if (address == null) {
            return Response.err(ServiceUtils.getLastParseError());
        }

        return Response.ok(threading.executeReadUnchecked(() -> {
            Listing listing = program.getListing();
            Map<String, Object> result = new LinkedHashMap<>(
                ServiceUtils.addressToJson(address, program));
            String first = null;
            for (CommentType type : List.of(
                    CommentType.PLATE,
                    CommentType.PRE,
                    CommentType.EOL,
                    CommentType.POST,
                    CommentType.REPEATABLE)) {
                String value = listing.getComment(type, address);
                result.put(type.name().toLowerCase(Locale.ROOT), value);
                if (first == null && value != null && !value.isBlank()) {
                    first = value;
                }
            }
            result.put("comment", first);
            result.put("has_comment", first != null);
            return result;
        }));
    }

    @McpTool(
        path = "/set_comment",
        method = "POST",
        description = "Replace or clear one exact-address listing comment"
    )
    public Response setComment(
            @Param(
                value = "address",
                source = ParamSource.BODY)
                String addressText,
            @Param(
                value = "comment_type",
                source = ParamSource.BODY,
                schemaFragment = COMMENT_TYPE_SCHEMA)
                String commentType,
            @Param(value = "comment", source = ParamSource.BODY)
                String comment,
            @Param(
                value = "program",
                description = "Target program name",
                defaultValue = "")
                String programName) {
        ServiceUtils.ProgramOrError resolved =
            ServiceUtils.getProgramOrError(programs, programName);
        if (resolved.hasError()) {
            return resolved.error();
        }
        if (comment == null) {
            return Response.err("comment is required");
        }

        CommentType type;
        try {
            type = parseCommentType(commentType);
        } catch (IllegalArgumentException error) {
            return Response.err(error.getMessage());
        }

        Program program = resolved.program();
        try {
            AddressCommentCore.Plan plan = threading.executeWrite(
                program,
                "Set comment",
                () -> {
                    AddressCommentCore.ResolvedAddress target =
                        comments.resolveAddress(program, addressText);
                    return applyComment(program, target, type, comment);
                });
            return Response.ok(renderComment(program, plan));
        } catch (Exception error) {
            return Response.err(
                error.getMessage() == null
                    ? "failed to set comment"
                    : error.getMessage());
        }
    }

    private record CommentRequest(String address, CommentType type, String text) {}

    private static CommentType parseCommentType(String kind) {
        try {
            return CommentType.valueOf(kind.toUpperCase(Locale.ROOT));
        } catch (RuntimeException error) {
            throw new IllegalArgumentException("comment_type must be plate, pre, eol, post, or repeatable");
        }
    }

    private AddressCommentCore.Plan applyComment(Program program, AddressCommentCore.ResolvedAddress target,
            CommentType type, String text) {
        AddressCommentCore.Plan plan = comments.plan(program, target, type, text,
            text.isEmpty() ? AddressCommentCore.WriteMode.REMOVE : AddressCommentCore.WriteMode.REPLACE);
        comments.apply(program, plan);
        return plan;
    }

    private static JsonObject renderComment(Program program, AddressCommentCore.Plan plan) {
        JsonObject result = new JsonObject();
        ServiceUtils.addressToJson(plan.address(), program).forEach(
            (key, value) -> result.addProperty(key, String.valueOf(value)));
        result.add("previous", plan.previous() == null ? JsonNull.INSTANCE : new JsonPrimitive(plan.previous()));
        result.add("resulting", plan.resulting() == null ? JsonNull.INSTANCE : new JsonPrimitive(plan.resulting()));
        result.addProperty("changed", plan.changed());
        return result;
    }

    @McpTool(path = "/set_comments", method = "POST",
        description = "Atomically replace or clear exact-address listing comments")
    public Response setComments(
            @Param(value = "comments", source = ParamSource.BODY, schemaFragment = COMMENTS_SCHEMA,
                description = "Native JSON array of comment entries") Object value,
            @Param(value = "program", description = "Target program name", defaultValue = "") String programName) {
        ServiceUtils.ProgramOrError resolved = ServiceUtils.getProgramOrError(programs, programName);
        if (resolved.hasError()) return resolved.error();
        Program program = resolved.program();
        try {
            if (!(value instanceof List<?> entries) || entries.isEmpty()) {
                throw new IllegalArgumentException("comments must be a nonempty native JSON array");
            }
            List<CommentRequest> requests = new ArrayList<>();
            for (int i = 0; i < entries.size(); i++) {
                try {
                    if (!(entries.get(i) instanceof Map<?, ?> entry)
                            || !entry.keySet().equals(Set.of("address", "comment_type", "comment"))
                            || !(entry.get("address") instanceof String address)
                            || !(entry.get("comment_type") instanceof String kind)
                            || !(entry.get("comment") instanceof String text)) {
                        throw new IllegalArgumentException("expected address, comment_type and comment strings");
                    }
                    requests.add(new CommentRequest(address, parseCommentType(kind), text));
                } catch (RuntimeException error) {
                    throw new IllegalArgumentException("comments[" + i + "]: " + error.getMessage(), error);
                }
            }
            return threading.executeWrite(program, "Set comments", () -> {
                List<AddressCommentCore.ResolvedAddress> targets = new ArrayList<>();
                for (int i = 0; i < requests.size(); i++) {
                    try {
                        targets.add(comments.resolveAddress(program, requests.get(i).address()));
                    } catch (RuntimeException error) {
                        throw new IllegalArgumentException("comments[" + i + "]: " + error.getMessage(), error);
                    }
                }
                JsonArray results = new JsonArray();
                for (int i = 0; i < requests.size(); i++) {
                    CommentRequest request = requests.get(i);
                    AddressCommentCore.Plan plan = applyComment(program, targets.get(i), request.type(), request.text());
                    JsonObject result = renderComment(program, plan);
                    result.addProperty("index", i);
                    results.add(result);
                }
                JsonObject result = new JsonObject();
                result.add("results", results);
                return Response.ok(result);
            });
        } catch (Exception error) {
            return Response.err(error.getMessage() == null ? "failed to set comments" : error.getMessage());
        }
    }
}
