src = [
  'psk_passwd.c',
  'anon_ecdh.c',
  'rsa.c',
  'srp_passwd.c',
  'rsa_psk.c',
  'anon.c',
  'dhe.c',
  'cert.c',
  'srp_rsa.c',
  'vko_gost.c',
  'dh_common.c',
  'ecdhe.c',
  'srp_kx.c',
  'psk.c',
  'srp_sb64.c',
  'dhe_psk.c',
]

auth = library('auth', src, include_directories: incdirs)
auth_dep = declare_dependency(include_directories: incdirs,
  link_with: auth)
