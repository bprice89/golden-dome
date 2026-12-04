# JSON logs so Wazuh's JSON decoder can parse them.
redef LogAscii::use_json = T;
# id.orig_h -> id_orig_h: Wazuh's archives index maps data.id as a keyword, so a nested id object is rejected.
redef Log::default_scope_sep = "_";
# One worker per interface, so no fanout group (workers on different bridges can't share id 23).
redef AF_Packet::enable_fanout = F;
