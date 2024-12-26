src = [
  '../../../gnulib/lib/uniconv/u16-strconv-to-locale.c',
  '../../../gnulib/lib/uniconv/u16-strconv-from-locale.c',
  '../../../gnulib/lib/uniconv/u8-strconv-from-enc.c',
  '../../../gnulib/lib/uniconv/u32-strconv-to-enc.c',
  '../../../gnulib/lib/uniconv/u8-strconv-to-locale.c',
  '../../../gnulib/lib/uniconv/u16-conv-from-enc.c',
  '../../../gnulib/lib/uniconv/u32-strconv-to-locale.c',
  '../../../gnulib/lib/uniconv/u8-conv-from-enc.c',
  '../../../gnulib/lib/uniconv/u8-conv-to-enc.c',
  '../../../gnulib/lib/uniconv/u16-strconv-from-enc.c',
  '../../../gnulib/lib/uniconv/u32-strconv-from-enc.c',
  '../../../gnulib/lib/uniconv/u16-strconv-to-enc.c',
  '../../../gnulib/lib/uniconv/u32-conv-to-enc.c',
  '../../../gnulib/lib/uniconv/u32-conv-from-enc.c',
  '../../../gnulib/lib/uniconv/u8-strconv-to-enc.c',
  '../../../gnulib/lib/uniconv/u32-strconv-from-locale.c',
  '../../../gnulib/lib/uniconv/u16-conv-to-enc.c',
  '../../../gnulib/lib/uniconv/u8-strconv-from-locale.c',
]

uniconv = library('uniconv', src, include_directories : incdirs)
uniconv_dep = declare_dependency(include_directories : incdirs,
  link_with : uniconv)
