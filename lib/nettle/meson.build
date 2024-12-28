src = [
  'sysrng-getentropy.c',
  'cipher.c',
  'rnd.c',
  'sysrng-bcrypt.c',
  'mpi.c',
  'init.c',
  'sysrng-windows.c',
  'mac.c',
  'prf.c',
  'rnd-fips.c',
  'rnd-fuzzer.c',
  'gost_keywrap.c',
  'sysrng-netbsd.c',
  'pk.c',
  'sysrng-linux.c',
]

nettle = library('nettle', src, include_directories: incdirs)
nettle_dep = declare_dependency(include_directories: incdirs,
  link_with: nettle)
