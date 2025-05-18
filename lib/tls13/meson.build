src = [
  'finished.c',
  'certificate.c',
  'key_update.c',
  'encrypted_extensions.c',
  'certificate_request.c',
  'anti_replay.c',
  'psk_ext_parser.c',
  'hello_retry.c',
  'session_ticket.c',
  'post_handshake.c',
  'certificate_verify.c',
  'early_data.c',
]

tls13 = library('tls13', src, include_directories: incdirs)
tls13_dep = declare_dependency(include_directories: incdirs,
  link_with: tls13)
