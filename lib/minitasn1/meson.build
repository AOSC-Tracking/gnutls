src_libtasn1 = files(
  '../../devel/libtasn1/lib/coding.c',
  '../../devel/libtasn1/lib/decoding.c',
  '../../devel/libtasn1/lib/element.c',
  '../../devel/libtasn1/lib/errors.c',
  '../../devel/libtasn1/lib/gstr.c',
  '../../devel/libtasn1/lib/parser_aux.c',
  '../../devel/libtasn1/lib/structure.c',
  '../../devel/libtasn1/lib/version.c',
)

conf_data = configuration_data()
conf_data.set('GUARD_PREFIX', 'GL')
conf_data.set('HAVE_GETOPT_H', 1)
conf_data.set('INCLUDE_NEXT', 'include')
conf_data.set('NEXT_GETOPT_H', '<arg-nonnull.h>')
configure_file(input: '../../devel/libtasn1/gnulib/lib/getopt.in.h',
               output: 'getopt.h',
               configuration: conf_data)

conf_data = configuration_data()
conf_data.set('HAVE_SYS_CDEFS_H', 0)
configure_file(input: '../../devel/libtasn1/gnulib/lib/getopt-cdefs.in.h',
               output: 'getopt-cdefs.h',
               configuration: conf_data)

src_getopt = files(
  '../../devel/libtasn1/gnulib/lib/getopt.c',
  '../../devel/libtasn1/gnulib/lib/getopt1.c',
)

src_gettimeofday = files(
  '../../devel/libtasn1/gnulib/lib/gettimeofday.c',
)

src_ctype = files(
  '../../devel/libtasn1/gnulib/lib/c-ctype.c',
)

getopt = library('getopt', src_getopt, include_directories: incdirs)
gettimeofday = library('gettimeofday', src_gettimeofday, include_directories: incdirs)
ctype = library('ctype', src_ctype, include_directories: incdirs)

libtasn1 = library('libtasn1', src_libtasn1, include_directories: incdirs, link_with: [getopt, gettimeofday, ctype])


src = files(
  'coding.c',
  'decoding.c',
  'element.c',
  'errors.c',
  'gstr.c',
  'parser_aux.c',
  'structure.c',
  'version.c',
)

minitasn1 = library('minitasn1', src, include_directories: incdirs, link_with: [libtasn1, ctype])
