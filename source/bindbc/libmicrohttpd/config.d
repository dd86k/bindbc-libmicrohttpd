module bindbc.libmicrohttpd.config;

/// 
enum LibMicroHTTPDSupport
{
    /// No libmicrohttpd libraries were found.
    noLibrary,
    /// An older version of the library was found compared
    /// to the one configured.
    badLibrary,
    /// Version 0.9.59, c. Ubuntu 18.04, baseline
    v000959 = 0x00095900,
    /// Version 0.9.66, c. Ubuntu 20.04
    v000966 = 0x00096600,
    /// Version 0.9.75, c. Ubuntu 22.04, includes 0.9.72 additions
    v000975 = 0x00097500,
    /// Version 1.0.0, c. Ubuntu 24.04, includes 0.9.77 additions
    v001000 = 0x01000000,
    /// Version 1.0.1, same API as 1.0.0, c. Debian 13
    v001001 = 0x01000100,
    /// Version 1.0.3, adds binary zero URI path support
    v001003 = 0x01000300,
    /// Latest version supported by this library
    latest = v001003,
}

version (LibMicroHTTPD_v001003)
{
    /// Current version of the library in packed BCD form.
    /// Note: Version number components are coded as Simple Binary-Coded Decimal
    /// (also called Natural BCD or BCD 8421). While they are hexadecimal numbers,
    /// they are parsed as decimal numbers.
    /// Example: 0x01093001 = 1.9.30-1.
    enum MHD_VERSION = LibMicroHTTPDSupport.v001003;
}
else version (LibMicroHTTPD_v001001)
{
    /// Ditto
    enum MHD_VERSION = LibMicroHTTPDSupport.v001001;
}
else version (LibMicroHTTPD_v001000)
{
    /// Ditto
    enum MHD_VERSION = LibMicroHTTPDSupport.v001000;
}
else version (LibMicroHTTPD_v000975)
{
    /// Ditto
    enum MHD_VERSION = LibMicroHTTPDSupport.v000975;
}
else version (LibMicroHTTPD_v000966)
{
    /// Ditto
    enum MHD_VERSION = LibMicroHTTPDSupport.v000966;
}
else
{
    /// Ditto
    enum MHD_VERSION = LibMicroHTTPDSupport.v000959;
}