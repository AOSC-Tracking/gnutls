project('gnutls', 'c')

localedir = get_option('localedir')
add_global_arguments(
  '-DHAVE_CONFIG_H',
  '-DLOCALEDIR="' + localedir + '"',
  '-DNORETURN=__attribute__ ((__noreturn__))',
  '-DPRINTF_STYLE(f, a)=__attribute__ ((__format__ (__printf__, f, a)))',
  '-DUNUSED=__attribute__ ((__unused__))',
  '-DWORD_BIT=64',
  language : 'c'
)

gmp = dependency('gmp')

# not in use yet
gettext = dependency('intl')
p11kit = dependency('p11-kit-1')

# include config.h and attribute.h
incdirs = include_directories('.', 'gnulib/lib', 'lib/includes', 'lib')

subdir('lib')
