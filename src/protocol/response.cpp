#include "protocol/response.hpp"

namespace ms::protocol {

using json::Writer;

void write_entry_slot(Writer& w, const EntrySlot& s) {
    w.begin_object()
        .key("Grouping").string(s.Grouping)
        .key("ProxyInfo").begin_object()
            .key("Name").string(s.Proxy.Name)
            .key("Address").string(s.Proxy.Address)
            .key("Type").string(s.Proxy.Type)
        .end_object()
        .key("InvokeDuration").int64(s.InvokeDuration)
        .key("Matrices");
    w.array(s.Matrices, [](Writer& ww, const MatrixResponse& m) {
        ww.begin_object().key("Type").string(m.Type).key("Payload").string(m.Payload).end_object();
    });
    w.end_object();
}

std::string response_to_wire(const SlaveResponse& r) {
    Writer w(json::Dialect::StdlibJson);
    w.begin_object()
        .key("ID").string(r.ID)
        .key("MiaoSpeedVersion").string(r.MiaoSpeedVersion)
        .key("Error").string(r.Error)
        .key("Result");
    if (!r.Result) {
        w.null();
    } else {
        w.begin_object().key("Request");
        write_request(w, r.Result->Request);
        w.key("Results");
        w.array(r.Result->Results, write_entry_slot);
        w.end_object();
    }
    w.key("Progress");
    if (!r.Progress) {
        w.null();
    } else {
        w.begin_object().key("Index").int64(r.Progress->Index).key("Record");
        write_entry_slot(w, r.Progress->Record);
        w.key("Queuing").int64(r.Progress->Queuing).end_object();
    }
    w.end_object();
    std::string out = w.take();
    out.push_back('\n');
    return out;
}

namespace {
EntrySlot parse_slot(const json::Value& v) {
    EntrySlot s;
    if (!v.is_object()) return s;
    if (auto* x = v.field("Grouping")) s.Grouping = x->as_string();
    if (auto* p = v.field("ProxyInfo"); p && p->is_object()) {
        if (auto* x = p->field("Name")) s.Proxy.Name = x->as_string();
        if (auto* x = p->field("Address")) s.Proxy.Address = x->as_string();
        if (auto* x = p->field("Type")) s.Proxy.Type = x->as_string();
    }
    if (auto* x = v.field("InvokeDuration")) s.InvokeDuration = x->as_int64();
    if (auto* m = v.field("Matrices"); m && m->is_array()) {
        s.Matrices.emplace();
        for (const auto& e : m->items) {
            MatrixResponse r;
            if (auto* x = e.field("Type")) r.Type = x->as_string();
            if (auto* x = e.field("Payload")) r.Payload = x->as_string();
            s.Matrices->push_back(std::move(r));
        }
    }
    return s;
}
}  // namespace

SlaveResponse parse_response(std::string_view text) {
    auto v = json::parse(text);
    SlaveResponse r;
    if (auto* x = v.field("ID")) r.ID = x->as_string();
    if (auto* x = v.field("MiaoSpeedVersion")) r.MiaoSpeedVersion = x->as_string();
    if (auto* x = v.field("Error")) r.Error = x->as_string();
    if (auto* res = v.field("Result"); res && res->is_object()) {
        SlaveTask t;
        if (auto* rq = res->field("Request"); rq && rq->is_object()) {
            Writer w;
            json::write_value(w, *rq);
            t.Request = parse_request(w.str());
        }
        if (auto* arr = res->field("Results"); arr && arr->is_array())
            for (const auto& e : arr->items) t.Results.push_back(parse_slot(e));
        r.Result = std::move(t);
    }
    if (auto* p = v.field("Progress"); p && p->is_object()) {
        SlaveProgress pr;
        if (auto* x = p->field("Index")) pr.Index = static_cast<int>(x->as_int64());
        if (auto* x = p->field("Record")) pr.Record = parse_slot(*x);
        if (auto* x = p->field("Queuing")) pr.Queuing = static_cast<int>(x->as_int64());
        r.Progress = std::move(pr);
    }
    return r;
}

}  // namespace ms::protocol
