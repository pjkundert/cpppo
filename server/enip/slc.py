#! /usr/bin/env python3

#
# Cpppo -- Communication Protocol Python Parser and Originator
#
# Copyright (c) 2026, Hard Consulting Corporation.
#
# Cpppo is free software: you can redistribute it and/or modify it under the
# terms of the GNU General Public License as published by the Free Software
# Foundation, either version 3 of the License, or (at your option) any later
# version.  See the LICENSE file at the top of the source tree.
#
# Cpppo is distributed in the hope that it will be useful, but WITHOUT ANY
# WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR
# A PARTICULAR PURPOSE.  See the GNU General Public License for more details.
#

from __future__ import absolute_import, print_function, division
try:
    from future_builtins import zip, map # Use Python 3 "lazy" zip, map
except ImportError:
    pass

__author__                      = "Bruno Giacomazzi"
__email__                       = "brunoceg1@gmail.com"
__copyright__                   = "Copyright (c) 2026 Hard Consulting Corporation"
__license__                     = "Dual License: GPLv3 (or later) and Commercial (see LICENSE)"

"""
enip.slc	-- Simulate an SLC 500 / MicroLogix PLC's PCCC data files over EtherNet/IP

    python -m cpppo.server.enip.slc N7=INT[100] F8=REAL[100] B3=INT[10] T4=INT[30]

Clients (eg. pycomm3's SLCDriver) carry DF1 PCCC commands in the Execute PCCC service (0x4B) of the
PCCC Object (Class 0x67).  Each data file is the Tag named for it: <letter><file number>, eg. N7, F8,
B3, L9, T4, S2, O0, I1.  Requests address a file's bytes by element and sub-element (a word within a
3-word T, C or R element), so the Tag's type only decides how its bytes read back as values: use INT
for N, B, S, A, O, I, T, C and R files, DINT for L files and REAL for F files.

Supported commands:

    CMD FNC
    06  03	Diagnostic Status; returns the processor type (config 'Processor Type' in [PCCC])
    0F  A2	Protected Typed Logical Read w/ 3 Address Fields
    0F  AA	Protected Typed Logical Write w/ 3 Address Fields
    0F  AB	Protected Typed Logical Masked Write w/ 3 Address Fields

"""

__all__				= [ 'PCCC_Object', 'register_parsers', 'restore_parsers', 'main' ]

import logging
import struct
import sys
import traceback

from ...dotdict import dotdict
from .device import ( Object, resolve_tag, lookup )
from .parser import ( USINT, EPATH, typed_data, octets_drop, octets_noop, enip_format, status )
from .main import main as enip_main

log				= logging.getLogger( "enip.slc" )


class PCCC_Object( Object ):
    """The PCCC Object (Class 0x67).  The Execute PCCC (0x4B) request carries a Requestor ID (length,
    Vendor ID, Serial Number), then the DF1 command; the reply echoes the Requestor ID, then the DF1
    reply:

        Request:  | LEN | VENDOR  |    SERIAL     | CMD | STS |  TNS  | FNC | ...DATA... |
        Reply:    | LEN | VENDOR  |    SERIAL     | CMD | STS |  TNS  | ...DATA... |
                                                    |0x40

    A DF1 failure is reported in STS (the CIP status remains 0x00): 0x10 for an unsupported
    command, 0x50 for an address not in a known data file.

    """
    class_id			= 0x67

    EX_PCC_NAM			= "Execute PCCC"
    EX_PCC_CTX			= "execute_pccc"
    EX_PCC_REQ			= 0x4B
    EX_PCC_RPY			= EX_PCC_REQ | 0x80

    STS_ILLEGAL			= 0x10	# Illegal command or format
    STS_ADDRESS			= 0x50	# Addressing problem

    # File Type: (letter, bytes per element)
    FILES			= {
        0x82:	( 'O', 2 ),
        0x83:	( 'I', 2 ),
        0x84:	( 'S', 2 ),
        0x85:	( 'B', 2 ),
        0x86:	( 'T', 6 ),
        0x87:	( 'C', 6 ),
        0x88:	( 'R', 6 ),
        0x89:	( 'N', 2 ),
        0x8A:	( 'F', 4 ),
        0x8E:	( 'A', 2 ),
        0x91:	( 'L', 4 ),
    }

    def __init__( self, name=None, **kwds ):
        super( PCCC_Object, self ).__init__( name=name, **kwds )
        self.processor_type	= self.config_str( 'Processor Type', '1747-L552' )

    def file_region( self, size, number, file_type, element, sub_element ):
        """Find the data file Tag's Attribute, and the [beg,end) byte range addressed in it."""
        letter,width		= self.FILES[file_type]
        res			= resolve_tag( "%s%d" % ( letter, number ))
        assert res, "No data file %s%d" % ( letter, number )
        attribute		= lookup( *res )
        beg			= element * width + sub_element * 2
        end			= beg + size
        assert end <= len( attribute ) * attribute.parser.struct_calcsize, \
            "%s%d:%d/%d (%d bytes) beyond end of file" % ( letter, number, element, sub_element, size )
        return attribute,beg,end

    @staticmethod
    def file_write( attribute, beg, values ):
        """Write the bytes values into attribute at byte offset beg, re-parsing the affected elements."""
        siz			= attribute.parser.struct_calcsize
        first,last		= beg // siz, ( beg + len( values ) + siz - 1 ) // siz
        buf			= bytearray( attribute.produce( first, last ))
        buf[beg-first*siz:beg-first*siz+len( values )] = values
        attribute[first:last]	= [ struct.unpack( attribute.parser.struct_format, bytes( buf[i:i+siz] ))[0]
                                    for i in range( 0, len( buf ), siz ) ]

    def execute( self, cmd, fnc, args ):
        """Execute a DF1 command, returning (STS, reply data)."""
        if cmd == 0x06 and fnc == 0x03:
            # Diagnostic Status: the catalog number is at bytes 5-15
            return 0x00, b'\x00\xee\x00\x00\x00' + self.processor_type.ljust( 11 )[:11].encode( 'iso-8859-1' )
        if cmd == 0x0F and fnc in ( 0xA2, 0xAA, 0xAB ):
            size,number,file_type,element,sub_element = bytearray( args[:5] )
            try:
                attribute,beg,end = self.file_region( size, number, file_type, element, sub_element )
            except Exception as exc:
                log.normal( "%s PCCC address failed: %s", self, exc )
                return self.STS_ADDRESS, b''
            if fnc == 0xA2:
                return 0x00, attribute.produce()[beg:end]
            values		= bytearray( args[5:] )
            if fnc == 0xAB:
                # A UINT mask selects the bits written in each word
                mask		= struct.unpack( '<H', bytes( values[:2] ))[0]
                values		= values[2:]
                old		= bytearray( attribute.produce()[beg:end] )
                for i in range( 0, len( values ) - 1, 2 ):
                    o,v		= struct.unpack( '<HH', bytes( old[i:i+2] + values[i:i+2] ))
                    values[i:i+2] = struct.pack( '<H', ( o & ~mask | v & mask ) & 0xFFFF )
            if len( values ) != size:
                return self.STS_ILLEGAL, b''
            self.file_write( attribute, beg, values )
            return 0x00, b''
        return self.STS_ILLEGAL, b''

    def request( self, data, addr=None ):
        if ( data.get( 'service' ) != self.EX_PCC_REQ
             and not ( self.EX_PCC_CTX in data and data.setdefault( 'service', self.EX_PCC_REQ ) == self.EX_PCC_REQ )):
            return super( PCCC_Object, self ).request( data, addr=addr )

        if log.isEnabledFor( logging.DETAIL ):
            log.detail( "%s Request: %s", self, enip_format( data ))
        data.service           |= 0x80
        try:
            data.status		= 0x13	# Not enough data
            data.pop( 'status_ext', None )
            raw			= bytearray( data[self.EX_PCC_CTX].data )
            requestor,df1	= raw[:raw[0]], raw[raw[0]:]
            assert len( df1 ) >= 4, "DF1 command too short"
            cmd,tns		= df1[0], df1[2:4]
            fnc			= df1[4] if len( df1 ) > 4 else None
            sts,reply		= self.execute( cmd, fnc, bytes( df1[5:] ))
            data[self.EX_PCC_CTX] = dotdict()
            data[self.EX_PCC_CTX].data = list( requestor + bytearray([ cmd | 0x40, sts ]) + tns + bytearray( reply ))
            data.status		= 0x00
        except Exception as exc:
            log.normal( "%r Service 0x%02x %s failed with Exception: %s\nRequest: %s\n%s", self,
                        data.service, self.EX_PCC_NAM, exc, enip_format( data ),
                        ''.join( traceback.format_exception( *sys.exc_info() )))
            assert data.status != 0x00, \
                "Implementation error: must specify .status before raising Exception!"

        data.input		= bytearray( self.produce( data ))
        return True

    @classmethod
    def produce( cls, data ):
        result			= b''
        if cls.EX_PCC_CTX in data and data.setdefault( 'service', cls.EX_PCC_REQ ) == cls.EX_PCC_REQ:
            result	       += USINT.produce(	data.service )
            result	       += EPATH.produce(	data.path )
            result	       += typed_data.produce(	data[cls.EX_PCC_CTX], tag_type=USINT.tag_type )
        elif data.get( 'service' ) == cls.EX_PCC_RPY:
            result	       += USINT.produce(	data.service )
            result	       += b'\x00' # reserved
            result	       += status.produce(	data )
            if data.status == 0x00:
                result	       += typed_data.produce(	data[cls.EX_PCC_CTX], tag_type=USINT.tag_type )
        else:
            result		= super( PCCC_Object, cls ).produce( data )
        return result


def __execute_pccc():
    """Execute PCCC Service; the Requestor ID and DF1 command follow the path, to the end"""
    srvc			= USINT(			context='service' )
    srvc[True]		= path	= EPATH(			context='path' )
    path[True]			= typed_data( 			context=PCCC_Object.EX_PCC_CTX,
                                                tag_type=USINT.tag_type,
                                                terminal=True )
    return srvc

def __execute_pccc_reply():
    """Execute PCCC Service (reply)"""
    srvc			= USINT(			context='service' )
    srvc[True]	 	= rsvd	= octets_drop(	'reserved',	repeat=1 )
    rsvd[True]		= stts	= status()
    stts[True]			= typed_data( 			context=PCCC_Object.EX_PCC_CTX,
                                                tag_type=USINT.tag_type,
                                                terminal=True )
    stts[None]			= octets_noop(	'nodata',
                                                terminal=True )
    return srvc


def register_parsers():
    """Register the Execute PCCC request and reply parsers, replacing any others for 0x4B/0xCB, and
    return the replaced ones (for restore_parsers).

    All Objects share one parser, so Object-specific service codes can collide: 0x4B is also HART's
    Read Dynamic Variables (enip.hart).  Hence this is not done on import; main calls it, since an SLC
    simulator has no HART I/O.

    """
    replaced			= []
    for number,name,machine in (
            ( PCCC_Object.EX_PCC_REQ, PCCC_Object.EX_PCC_NAM,		__execute_pccc() ),
            ( PCCC_Object.EX_PCC_RPY, PCCC_Object.EX_PCC_NAM + " Reply",	__execute_pccc_reply() )):
        replaced.append( unregister_parser( number ))
        Object.register_service_parser( number=number, name=name, short=PCCC_Object.EX_PCC_CTX, machine=machine )
    return replaced


def unregister_parser( number ):
    """Remove the parser registered for service number, returning (number, name, parser), or None."""
    enc				= Object.parser.encode( number )
    if enc not in Object.service:
        return None
    name			= Object.service.pop( enc )
    Object.service.pop( name, None )
    initial			= Object.parser.initial
    return number, name, dict.pop( initial, initial.encode( Object.transit.pop( enc )))


def restore_parsers( replaced ):
    """Restore the parsers replaced by register_parsers."""
    for number in ( PCCC_Object.EX_PCC_REQ, PCCC_Object.EX_PCC_RPY ):
        unregister_parser( number )
    for entry in replaced:
        if entry:
            number,name,machine	= entry
            enc			= Object.parser.encode( number )
            Object.service[enc]	= name
            Object.service[name] = enc
            Object.transit[enc]	= chr( enc ) if sys.version_info[0] < 3 and enc >= 0 else enc
            Object.parser.initial[Object.transit[enc]] = machine


def main( argv=None, **kwds ):
    """Set up the PCCC Object (enip_main will set up the other Logix-like objects), and serve the data
    file Tags supplied on the command line."""
    if Object.service.get( Object.parser.encode( PCCC_Object.EX_PCC_REQ )) != PCCC_Object.EX_PCC_NAM:
        register_parsers()
    if not lookup( PCCC_Object.class_id, 1 ):
        PCCC_Object( name="PCCC", instance_id=1 )
    return enip_main( argv=argv, **kwds )


if __name__ == "__main__":
    sys.exit( main() )
