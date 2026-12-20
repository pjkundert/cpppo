
#
# Cpppo -- Communication Protocol Python Parser and Originator
#
# Copyright (c) 2026, Dominion Research & Development Corp.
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

__copyright__                   = "Copyright (c) 2026 Dominion Research & Development Corp."
__license__                     = "Dual License: GPLv3 (or later) and Commercial (see LICENSE)"


"""
enip.taglist	-- A Logix Controller's tag list: the Symbol (0x6B) and Template (0x6C) Objects

A client (eg. pylogix's GetTagList) lists a Logix Controller's tags with three kinds of request:

- Symbol Object, Get_Instance_Attribute_List (0x55) from instance N: each tag at or after N, as its
  instance, then each Attribute asked (1 name, 2 symbol type, 3 and 5 addresses, 6 software control,
  7 element size, 8 dimensions, 10 external access).  While tags remain, the
  reply status is 0x06, and the client asks again from the instance after the last one it got.
- The same, after a symbolic segment "Program:<name>", for each program the controller scope lists.
- Template Object, instance = a structure's template: Get_Attribute_List (0x03), then Read Template
  (0x4C; a byte offset and count) for its definition, in parts while the reply status is 0x06.

We list the Tags the simulator serves, read from its symbol table; listing changes nothing.  A Tag's
name is its Logix path, so these Tags:

    Line.Station[1].Status.State=INT  Program:Cell_1.Shift.Total=DINT

make Line a structure, Station in it an array of 2 structures, Status in each element a structure,
and State an INT; and list Program:Cell_1 at controller scope, with Shift in that program.  The
elements of an array share one structure, so its members are every member any element's Tags name.
An indexed name makes an array reaching that index.  A Tag naming an array without its last index
(Zones beside Zones[3]) is that array.  A Tag declared [n], n > 1, is an array of n elements.  A
LOGIX_STRING Tag is the built-in Logix STRING.  A Tag whose type or name has no Logix tag list form
(eg. a CIP SSTRING) is left out, and logged.  If Tags give one name two types or shapes, there is no
consistent list: each request is answered with status 0x0C, and the reason is logged.

A Tag declaration names no structure type, nor byte layout.  So, each structure's type is named for
its place (eg. Line_Station_Status), and its members are laid out in order on natural alignment.

Not in a source we hold; each is what pylogix needs, and should be checked against a Controller:

- Template Attribute 3 is a UINT (pylogix reads the member count where a UINT Attribute 3 would put
  it); we answer 0.
- After the structure's name come ";n" and two octets per member (MEMBER_SCOPE); pylogix reads the
  low two bits of the second as the member's external access, 3: read/write.
- A program's symbol type (PROGRAM_SYMBOL).
- A structure handle is a checksum of its definition; a Controller's algorithm is not known.

Requests within a Multiple Service Packet, and reads of a Tag by its Symbol instance, are not served.

"""

__all__				= ['Symbol', 'Template', 'TagListError', 'build', 'served_tags', 'listing']

import collections
import logging
import re
import struct
import sys
import threading
import zlib

from ...dotdict import dotdict
from . import device, parser
from .device import Object
from .parser import ( USINT, UINT, UDINT, LOGIX_STRING, octets_encode, status )

log				= logging.getLogger( "enip.tag" )

SUCCESS				= 0x00
PATH_DESTINATION_UNKNOWN	= 0x05
PARTIAL_TRANSFER		= 0x06
SERVICE_NOT_SUPPORTED		= 0x08
OBJECT_STATE_CONFLICT		= 0x0C
REPLY_DATA_TOO_LARGE		= 0x11
NOT_ENOUGH_DATA			= 0x13
ATTRIBUTE_NOT_SUPPORTED		= 0x14
GENERAL_ERROR			= 0xFF
BEYOND_END			= 0x2105	# Extended status: a read beginning past the end

# The most data octets in one reply.  It fits the smallest connection pylogix opens (504 octets)
# with the reply's headers, so every client gets whole replies.
REPLY_DATA_BYTES		= 480

# A symbol type: bit 15 marks a structure, bits 13-14 count the dimensions, and the low 12 bits are
# the template or the elementary type.  A template member has at most one dimension (ARRAY_BIT).
STRUCT_BIT			= 0x8000
DIMS_SHIFT			= 13
ARRAY_BIT			= 0x2000
PROGRAM_SYMBOL			= 0x1068	# Estimate: see above
# The Symbol Attributes we answer: 1 Name, 2 Symbol Type, 3 Symbol Address, 5 Symbol Object Address,
# 6 Software Control, 7 Bytes in one element, 8 Dimensions, 10 External Access.  A simulator has no
# memory to address, so it gives each Symbol its instance number as its Symbol Address, and the
# Symbol class in the top octet over it as its Symbol Object Address: distinct, and stable.  pycomm3
# reads both, and uses neither.
SYMBOL_ATTRIBUTES		= ( 1, 2, 3, 5, 6, 7, 8, 10 )
BASE_TAG			= 1 << 26	# Software Control bit: a base Tag, not an alias
EXTERNAL_READ_WRITE		= 0
MEMBER_SCOPE			= b'\x01\x03'	# Estimate: neither octet may be 0x00 or ';'

# A client reads (definition words x 4) - 23 octets of a template (Rockwell's rule), or that rounded
# up to whole words; we hold the larger, so either read is whole.
TEMPLATE_SIZE_OFFSET		= 23
TEMPLATE_HELD_OFFSET		= 20

# Structures get template instances from FIRST_TEMPLATE up.  A template whose low octet reads as
# an elementary type (0xA0-0xDF), or as 0, confuses a client that tests the low octet for one (as
# pylogix does), so no structure gets one.
FIRST_TEMPLATE			= 0x0101

BOOL				= parser.BOOL.tag_type
SINT				= parser.SINT.tag_type
DINT				= parser.DINT.tag_type
BOOL_ARRAY			= 0xD3		# A BOOL array is packed in DWORDs, and listed as this type
ELEMENTARY_BYTES		= dict( ( cls.tag_type, cls.struct_calcsize ) for cls in (
    parser.BOOL, parser.SINT, parser.INT, parser.DINT, parser.LINT, parser.USINT, parser.UINT,
    parser.UDINT, parser.ULINT, parser.REAL, parser.LREAL ))

_NAME				= r'[A-Za-z_][A-Za-z0-9_]*'
_SEGMENT			= re.compile( r'(%s)(?:\[(\d+)\])?$' % _NAME )
_PROGRAM			= re.compile( r'[Pp]rogram:(%s)$' % _NAME )


class TagListError( ValueError ):
    """The Tags make no consistent Logix tag list.  The message says which Tag, and why."""


class Struct( object ):
    """A structure type: its members in order, and the template describing it."""
    def __init__( self, place, name='', template=0, builtin=False ):
        self.place		= place
        self.members		= collections.OrderedDict()
        self.name		= name
        self.template		= template
        self.builtin		= builtin
        self.size		= 0
        self.align		= 4
        self.definition		= b''

    def handle( self ):
        return self.template if self.builtin else zlib.crc32( self.definition ) & 0xFFFF

    def definition_words( self ):
        return -( -( len( self.definition ) + TEMPLATE_SIZE_OFFSET ) // 4 )


class Member( object ):
    """A Tag or structure member: an elementary type code or a Struct, and its elements.  The dim is
    0 for one value, else the element count; declared marks an array a Tag declares whole ([n]), and
    indexed one a Tag's name reaches by an index."""
    def __init__( self, name, code, struct_, dim=0, declared=False, indexed=False, offset=0 ):
        self.name		= name
        self.code		= code
        self.struct		= struct_
        self.dim		= dim
        self.declared		= declared
        self.indexed		= indexed
        self.offset		= offset

    def type_word( self ):
        if self.struct is not None:
            return STRUCT_BIT | self.struct.template
        if self.dim and self.code == BOOL:
            return BOOL_ARRAY
        return self.code

    def element_bytes( self ):
        """The octets in one element: a structure's size, a packed BOOL array's DWORD; 0 for a program."""
        if self.struct is not None:
            return self.struct.size
        if self.code is None:
            return 0
        return 4 if self.dim and self.code == BOOL else ELEMENTARY_BYTES[self.code]

    def symbol_type( self ):
        if self.code is None and self.struct is None:
            return PROGRAM_SYMBOL
        return self.type_word() | (( 1 << DIMS_SHIFT ) if self.dim else 0 )


class Listing( object ):
    """What the Symbol and Template Objects answer: each scope's Tags, and each structure."""
    def __init__( self, controller, programs, templates ):
        self.controller		= controller
        self.programs		= programs
        self.templates		= templates

    def scope( self, program=None ):
        """The Members listed at controller scope, or in the named "Program:<name>"; None if unknown."""
        if program is None:
            return list( self.controller.values() )
        found			= self.programs.get( program.lower() )
        return None if found is None else list( found.values() )


def _string():
    """The built-in Logix STRING: LEN, then 82 characters."""
    string			= Struct( place='STRING', name='STRING', builtin=True,
                                          template=LOGIX_STRING.structure_tag )
    string.members['len']	= Member( 'LEN', DINT, None )
    string.members['data']	= Member( 'DATA', SINT, None, dim=LOGIX_STRING.DATA_SIZE, declared=True, offset=4 )
    string.size			= LOGIX_STRING.struct_calcsize
    string.definition		= _definition( string )
    return string


def build( tags ):
    """The tag list of the Tags, each (name, CIP type code or LOGIX_STRING.structure_tag, elements).
    Leaves out a Tag with no Logix tag list form; raises TagListError if the Tags are inconsistent."""
    string			= _string()
    controller			= collections.OrderedDict()
    programs			= collections.OrderedDict()
    for name,code,count in tags:
        parts			= name.split( '.' )
        program			= _PROGRAM.match( parts[0] )
        problem			= (
            "a program is no Tag; a program Tag is Program:<name>.<tag>" if program and len( parts ) < 2
            else "type 0x%04X is no Logix elementary type or LOGIX_STRING" % code
                 if code != string.template and code not in ELEMENTARY_BYTES
            else "an indexed Tag holds one element, not %d" % count
                 if count != 1 and parts[-1].endswith( ']' )
            else None )
        for part in parts[1:] if program else parts:
            if problem is None and not _SEGMENT.match( part ):
                problem		= "%r is no Logix name with at most one index" % part
        if problem:
            log.warning( "Tag %s is not listed: %s", name, problem )
            continue
        scope,place		= controller,''
        if program:
            # A program is listed at controller scope, as a Member with no type
            key			= parts[0].lower()
            controller.setdefault( key, Member( parts[0], None, None ))
            scope,place		= programs.setdefault( key, collections.OrderedDict() ),program.group( 1 )
            parts		= parts[1:]
        _add( scope, parts, code, count, name, place, string )
    structs			= _structs( controller, programs )
    _name_and_number( structs )
    for s in reversed( structs ):	# a member's structure before its container's
        _lay_out( s )
    templates			= dict( ( s.template, s ) for s in structs )
    templates[string.template]	= string
    return Listing( controller, programs, templates )


def _add( scope, parts, code, count, name, place, string ):
    """Walk one Tag's name from its scope, making each structure and member it names."""
    members			= scope
    for i,part in enumerate( parts ):
        member_name,index	= _SEGMENT.match( part ).groups()
        place			= "%s_%s" % ( place, member_name ) if place else member_name
        leaf			= i == len( parts ) - 1
        kind_code,kind_struct	= None,None
        if leaf:
            if code == string.template:
                kind_struct	= string
            else:
                kind_code	= code
        indexed			= index is not None
        declared		= leaf and count > 1
        dim			= int( index ) + 1 if indexed else ( count if declared else 0 )
        found			= members.get( member_name.lower() )
        if found is None:
            if not leaf:
                kind_struct	= Struct( place=place )
            found		= members[member_name.lower()] = Member(
                member_name, kind_code, kind_struct, dim=dim, declared=declared, indexed=indexed )
        else:
            _check( found, leaf, kind_code, kind_struct, indexed, declared, dim, name )
            found.dim		= max( found.dim, dim )
            found.indexed	= found.indexed or indexed
        if not leaf:
            members		= found.struct.members


def _check( found, leaf, code, struct_, indexed, declared, dim, name ):
    """Another Tag names a member: it must agree with what the earlier Tags made it.  A Tag naming an
    array without an index (the name pylogix's type probe reads) names the array; a read of an
    array's name reads its first element."""
    if leaf and ( found.code != code or found.struct is not struct_ ):
        raise TagListError( "%s: %s has another type in an earlier Tag" % ( name, found.name ))
    if not leaf and ( found.struct is None or found.struct.builtin ):
        raise TagListError( "%s: %s is no structure in an earlier Tag" % ( name, found.name ))
    if declared or found.declared:
        same			= declared and found.declared and found.dim == dim
    else:
        same			= leaf or found.indexed == indexed
    if not same:
        raise TagListError( "%s: %s is not the same array in an earlier Tag" % ( name, found.name ))


def _structs( controller, programs ):
    """Every structure, each before its members' structures, in the order the Tags name them."""
    out				= []
    def walk( members ):
        for m in members:
            if m.struct is not None and not m.struct.builtin:
                out.append( m.struct )
                walk( m.struct.members.values() )
    walk( controller.values() )
    for scope in programs.values():
        walk( scope.values() )
    return out


def _name_and_number( structs ):
    taken			= set()
    template			= FIRST_TEMPLATE
    for s in structs:
        while 0xA0 <= template & 0xFF < 0xE0 or template & 0xFF == 0:
            template	       += 1
        if template >= LOGIX_STRING.structure_tag:
            raise TagListError( "More structures than template instances below 0x%04X" % (
                LOGIX_STRING.structure_tag ))
        name,n			= s.place,1
        while name.lower() in taken:
            n		       += 1
            name		= "%s_%d" % ( s.place, n )
        taken.add( name.lower() )
        s.name,s.template	= name,template
        template	       += 1


def _lay_out( s ):
    """Members in order, each on its natural alignment; the structure in whole DWORDs."""
    offset,align		= 0,4
    for m in s.members.values():
        if m.dim and m.code == BOOL:
            size,member_align	= ( m.dim + 31 ) // 32 * 4,4
        elif m.struct is not None:
            size,member_align	= m.struct.size * max( m.dim, 1 ),m.struct.align
        else:
            one			= ELEMENTARY_BYTES[m.code]
            size,member_align	= one * max( m.dim, 1 ),one
        offset			= -( -offset // member_align ) * member_align
        m.offset		= offset
        offset		       += size
        align			= max( align, member_align )
    s.align			= align
    s.size			= -( -offset // align ) * align
    s.definition		= _definition( s )


def _definition( s ):
    """A template's definition: for each member its info (an array's elements, else 0), type and
    offset; then "<name>;n", the scope octets, and each member's name, each ending in 0x00."""
    out				= b''.join(
        struct.pack( '<HHI', m.dim, m.type_word() | ( ARRAY_BIT if m.dim else 0 ), m.offset )
        for m in s.members.values() )
    out			       += s.name.encode( 'ascii' ) + b';n' + MEMBER_SCOPE * len( s.members ) + b'\x00'
    return out + b''.join( m.name.encode( 'ascii' ) + b'\x00' for m in s.members.values() )


def served_tags():
    """Each Tag in the simulator's symbol table: (name, type code, elements), in the order they were
    set up (or by name, where a dict keeps no order: Python < 3.7).  A LOGIX_STRING Tag's type code is
    its structure handle."""
    out				= []
    items			= list( device.symbol.items() )
    if sys.version_info < ( 3, 7 ):
        items.sort()
    for key,address in items:
        attribute		= device.lookup( address['class'], address['instance'], address['attribute'] )
        if attribute is None:
            continue
        name			= str( attribute.name ) if str( attribute.name ).lower() == key else key
        code			= attribute.parser.tag_type
        if isinstance( attribute.parser, LOGIX_STRING ):
            code		= attribute.parser.structure_tag
        out.append( ( name, code, len( attribute )))
    return out


def listing():
    """The tag list of the Tags served now (a TagListError if inconsistent), built again only when the
    served Tags change: their names, types or sizes.  The list depends on nothing else."""
    tags			= served_tags()
    with listing.lock:
        if listing.tags != tags:
            try:
                listing.value	= build( tags )
            except TagListError as exc:
                log.error( "No tag list: %s", exc )
                listing.value	= exc
            listing.tags	= tags
        return listing.value
listing.lock			= threading.Lock()
listing.tags			= None
listing.value			= None


class Symbol( Object ):
    """The Logix Symbol Object (Class 0x6B).  Its class instance (0) answers Get_Instance_Attribute_List
    for every scope and starting instance; the instances are the Tags, not Objects.  Other requests
    to an instance (eg. a Read Tag of a Tag placed at @0x6B/<instance>) are routed as usual."""
    class_id			= 0x6B

    GI_LST_NAM			= "Get Instance Attribute List"
    GI_LST_CTX			= "get_instance_attribute_list"
    GI_LST_REQ			= 0x55
    GI_LST_RPY			= GI_LST_REQ | 0x80

    class_routed		= ( GI_LST_REQ, )

    def request( self, data, addr=None ):
        if not ( data.get( 'service' ) == self.GI_LST_REQ
                 or self.GI_LST_CTX in data and data.setdefault( 'service', self.GI_LST_REQ ) == self.GI_LST_REQ ):
            return super( Symbol, self ).request( data, addr=addr )
        data.service	       |= 0x80
        data.status,found	= _symbols( data, listing() )
        data[self.GI_LST_CTX]	= dotdict( data=found )
        data.input		= bytearray( self.produce( data ))
        return True

    @classmethod
    def produce( cls, data ):
        if data.get( 'service' ) == cls.GI_LST_RPY:
            return _reply( data, cls.GI_LST_CTX )
        return super( Symbol, cls ).produce( data )


class Template( Object ):
    """The Logix Template Object (Class 0x6C).  Its class instance (0) answers Get_Attribute_List and
    Read Template for every structure; the instances are the templates, not Objects.  A request to an
    instance that does exist as an Object (eg. a Tag placed at @0x6C/5/1) is routed to it, as usual.
    Read Template shares service code 0x4C with Read Tag: a request routed to this class is parsed
    with its grammar, into .read_template.offset/.count."""
    class_id			= 0x6C

    RD_TPL_NAM			= "Read Template"
    RD_TPL_CTX			= "read_template"
    RD_TPL_REQ			= 0x4C
    RD_TPL_RPY			= RD_TPL_REQ | 0x80

    class_routed_virtual	= ( RD_TPL_REQ, Object.GA_LST_REQ )

    def request( self, data, addr=None ):
        if self.RD_TPL_CTX in data:
            data.service	= self.RD_TPL_RPY
            data.status,found	= _read_template( data, listing() )
            data[self.RD_TPL_CTX] = dotdict( data=found )
        elif self.GA_LST_CTX in data:
            data.service	= self.GA_LST_RPY
            data.status,found	= _template_attributes( data, listing() )
            data[self.GA_LST_CTX] = dotdict( data=found )
        else:
            return super( Template, self ).request( data, addr=addr )
        data.input		= bytearray( self.produce( data ))
        return True

    @classmethod
    def produce( cls, data ):
        if data.get( 'service' ) == cls.RD_TPL_RPY:
            return _reply( data, cls.RD_TPL_CTX )
        if data.get( 'service' ) == cls.GA_LST_RPY:
            return _reply( data, cls.GA_LST_CTX )
        return super( Template, cls ).produce( data )


def _reply( data, context ):
    """A reply: service, reserved, status, then any data (also on 0x06, Partial Transfer)."""
    result			= USINT.produce( data.service ) + b'\x00' + status.produce( data )
    if data.status in ( SUCCESS, PARTIAL_TRANSFER ):
        result		       += octets_encode( data[context].data )
    return result


def _scope( data ):
    """The "Program:<name>" symbolic segment before the class in the request path, if any."""
    first			= data.path['segment'][0]
    return first['symbolic'] if 'symbolic' in first else None


def _instance( data ):
    for seg in data.path['segment']:
        if 'instance' in seg:
            return seg['instance']
    return 0


def _symbols( data, tags ):
    """Get_Instance_Attribute_List: (status, data) for each Tag from the asked instance, as many as fit."""
    if isinstance( tags, TagListError ):
        return OBJECT_STATE_CONFLICT,b''
    ids				= data[Symbol.GI_LST_CTX]
    if any( a not in SYMBOL_ATTRIBUTES for a in ids ):
        return ATTRIBUTE_NOT_SUPPORTED,b''
    scope			= tags.scope( _scope( data ))
    if scope is None:
        return PATH_DESTINATION_UNKNOWN,b''
    start			= _instance( data )
    found			= b''
    for instance,m in enumerate( scope, 1 ):
        if instance < start:
            continue
        record			= struct.pack( '<I', instance )
        for a in ids:
            if a == 1:
                name		= m.name.encode( 'ascii' )
                record	       += struct.pack( '<H', len( name )) + name
            elif a == 2:
                record	       += struct.pack( '<H', m.symbol_type() )
            elif a == 3:	# Symbol Address: made up (see above)
                record	       += struct.pack( '<I', instance )
            elif a == 5:	# Symbol Object Address: likewise
                record	       += struct.pack( '<I', Symbol.class_id << 24 | instance )
            elif a == 6:	# Software Control: a base Tag, not an alias
                record	       += struct.pack( '<I', BASE_TAG )
            elif a == 7:	# Bytes in one element
                record	       += struct.pack( '<H', m.element_bytes() )
            elif a == 8:
                record	       += struct.pack( '<III', m.dim, 0, 0 )
            else:		# 10: External Access, Read/Write
                record	       += struct.pack( '<B', EXTERNAL_READ_WRITE )
        if len( found ) + len( record ) > REPLY_DATA_BYTES:
            return ( PARTIAL_TRANSFER if found else REPLY_DATA_TOO_LARGE ),found
        found		       += record
    return SUCCESS,found


def _template( data, tags ):
    if isinstance( tags, TagListError ):
        return OBJECT_STATE_CONFLICT,None
    template			= tags.templates.get( _instance( data ))
    if template is None or _scope( data ) is not None:
        return PATH_DESTINATION_UNKNOWN,None
    return SUCCESS,template


def _template_attributes( data, tags ):
    """Get_Attribute_List: each asked Attribute's ID, status and value."""
    sts,template		= _template( data, tags )
    if sts != SUCCESS:
        return sts,b''
    values			= {
        1:	struct.pack( '<H', template.handle() ),
        2:	struct.pack( '<H', len( template.members )),
        3:	struct.pack( '<H', 0 ),			# Estimate: see above
        4:	struct.pack( '<I', template.definition_words() ),
        5:	struct.pack( '<I', template.size ),
    }
    ids				= data[Object.GA_LST_CTX]
    found			= struct.pack( '<H', len( ids ))
    for a in ids:
        if a in values:
            found	       += struct.pack( '<HH', a, SUCCESS ) + values[a]
        else:
            found	       += struct.pack( '<HH', a, ATTRIBUTE_NOT_SUPPORTED )
    return SUCCESS,found


def _read_template( data, tags ):
    """Read Template: the definition from the offset, as much as is asked and fits."""
    sts,template		= _template( data, tags )
    if sts != SUCCESS:
        return sts,b''
    offset,count		= data.read_template.offset,data.read_template.count
    held			= template.definition.ljust(
        template.definition_words() * 4 - TEMPLATE_HELD_OFFSET, b'\x00' )
    if offset >= len( held ):
        data.status_ext		= {'size': 1, 'data': [BEYOND_END]}
        return GENERAL_ERROR,b''
    end				= min( offset + count, len( held ))
    part			= held[offset:min( end, offset + REPLY_DATA_BYTES )]
    return ( PARTIAL_TRANSFER if offset + len( part ) < end else SUCCESS ),part


# The Symbol and Template Objects' object class specific services: the data following the request's
# service code and path (see Object.register_specific_service_parser).

# Get_Instance_Attribute_List: a UINT count, then that many UINT Attribute IDs, into a list.
Symbol.register_specific_service_parser( number=Symbol.GI_LST_REQ, name=Symbol.GI_LST_NAM,
                                short=Symbol.GI_LST_CTX, machine=device.attribute_list( Symbol.GI_LST_CTX ))

def __read_template():
    """Read Template: a UDINT byte offset, and a UINT byte count."""
    offs			= UDINT(	'offset',	context=Template.RD_TPL_CTX, extension='.offset' )
    offs[True]			= UINT(		'count',	context=Template.RD_TPL_CTX, extension='.count',
                                        terminal=True )
    return offs
Template.register_specific_service_parser( number=Template.RD_TPL_REQ, name=Template.RD_TPL_NAM,
                                short=Template.RD_TPL_CTX, machine=__read_template() )
