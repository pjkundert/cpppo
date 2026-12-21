from __future__ import absolute_import
from __future__ import print_function
from __future__ import division

import contextlib
import logging
import re
import struct

import pytest

from ...automata import rememberable
from ...dotdict import dotdict
from . import client, device, logix, parser, taglist
from .device_test import simulator

has_pylogix			= False
try:
    import pylogix
    has_pylogix			= True
except Exception:
    pass

log				= logging.getLogger( "tag.test" )

# Each shape a Tag can make.  pylogix probes element 0 of each array first, so each indexed name
# has its twin at element 0.
TAGS				= [
    "Line.Station[1].Status.State=INT",		"Line.Station[0].Status.State=INT",
    "Line.Station[1].Data.Index=DINT",		"Line.Station[0].Data.Index=DINT",
    "Line.Mixer[1].Recipe=LOGIX_STRING",	"Line.Mixer[0].Recipe=LOGIX_STRING",
    "Line.Mixer[1].Stat.Running=BOOL",		"Line.Mixer[0].Stat.Running=BOOL",
    "Line.Mixer[2].IO.In.Ready=BOOL",		"Line.Mixer[0].IO.In.Ready=BOOL",
    "Line.Mixer[1].Data.Uptime=LINT",		"Line.Mixer[0].Data.Uptime=LINT",
    "Line.Scheduler.Zones=DINT[4]",
    "Line_Speed=REAL",
    "Counts=DINT[10]",
    "Batch=LOGIX_STRING",
    "Program:Cell_1.Shift.Picks.Done=DINT",
    "Program:Cell_1.Mode=INT",
    "Program:Cell_2.Mode=INT",
] + [
    # A structure whose definition, and a list, each needing more than one reply
    "Wide.Member_%02d=DINT" % i for i in range( 40 )
] + [
    "Spare_%02d=REAL" % i for i in range( 30 )
]
CODES				= dict( INT=0xC3, DINT=0xC4, REAL=0xCA, BOOL=0xC1, LINT=0xC5, SSTRING=0xDA,
                                        LOGIX_STRING=parser.LOGIX_STRING.structure_tag )

_DECLARED			= re.compile( r'(?P<name>[^=]+)=(?P<type>[A-Z_]+)(?:\[(?P<count>\d+)\])?$' )
_SEGMENT			= re.compile( r'(?P<name>[^\[]+)(?:\[(?P<index>\d+)\])?$' )


def declared( tags ):
    """The (name, type code, elements) of each Tag declaration."""
    out				= []
    for tag in tags:
        m			= _DECLARED.match( tag )
        out.append( ( m.group( 'name' ), CODES[m.group( 'type' )], int( m.group( 'count' ) or 1 )))
    return out


def differences( tags, listed, udts ):
    """Each way pylogix's tag list differs from the declared Tags.  A declared Tag must be listed with
    its type and shape along its name; and each listed Tag and member must be on a declared name."""
    found			= []
    roots			= dict( ( t.TagName.lower(), t ) for t in listed )
    by_type			= dict( ( t, dict( ( f.TagName.lower(), f ) for f in u.Fields ))
                                        for t,u in udts.items() )
    used_roots,used_members	= set(),set()
    for tag in tags:
        m			= _DECLARED.match( tag )
        name,kind,count		= m.group( 'name' ),m.group( 'type' ),int( m.group( 'count' ) or 1 )
        kind			= 'STRING' if kind == 'LOGIX_STRING' else kind
        parts			= name.split( '.' )
        if parts[0].startswith( 'Program:' ):
            used_roots.add( parts[0].lower() )
            parts		= [ parts[0] + '.' + parts[1] ] + parts[2:]
        node			= None
        for i,part in enumerate( parts ):
            seg			= _SEGMENT.match( part )
            base,index		= seg.group( 'name' ),seg.group( 'index' )
            if node is None:
                node		= roots.get( base.lower() )
                used_roots.add( base.lower() )
            else:
                udt		= udts.get( node.DataTypeValue ) if node.Struct else None
                node		= by_type[node.DataTypeValue].get( base.lower() ) if udt else None
                if udt is not None:
                    used_members.add( ( udt.Name, base.lower() ))
            if node is None:
                found.append( "%s: %s is not listed" % ( name, base ))
                break
            if index is not None and not ( node.Array and int( index ) < node.Size ):
                found.append( "%s: %s has no element %s" % ( name, base, index ))
            elif index is None and bool( node.Array ) != ( i == len( parts ) - 1 and count > 1 ):
                found.append( "%s: %s is listed as an array: %s" % ( name, base, node.Array ))
        else:
            if node.DataType != kind:
                found.append( "%s: listed as %s, declared %s" % ( name, node.DataType, kind ))
            if count > 1 and node.Size != count:
                found.append( "%s: listed with %d elements, declared %d" % ( name, node.Size, count ))
    found		       += [ "%s: listed, and no Tag declares it" % t.TagName
                                    for t in listed if t.TagName.lower() not in used_roots ]
    found		       += [ "%s.%s: listed, and no Tag declares it" % ( u.Name, f.TagName )
                                    for u in udts.values() if u.Name != "STRING"
                                    for f in u.Fields if ( u.Name, f.TagName.lower() ) not in used_members ]
    return found


@pytest.mark.skipif( not has_pylogix, reason="Needs pylogix" )
def test_pylogix_lists_each_tag_and_structure():
    with simulator( *TAGS ) as address:
        with pylogix.PLC( address[0] ) as plc:
            plc.Port		= address[1]
            assert plc.Write( "Program:Cell_1.Shift.Picks.Done", 42 ).Status == "Success"
            response		= plc.GetTagList()
            assert response.Status == "Success", response.Status
            listed,udts		= list( response.Value ),dict( plc.UDT )
            # Listing changes no value, and reads and writes still work beside it
            assert plc.Read( "Program:Cell_1.Shift.Picks.Done" ).Value == 42
            assert plc.Read( "Program:Cell_2.Mode" ).Value == 0
            assert plc.Write( "Line.Mixer[1].Recipe", "R-17" ).Status == "Success"
            assert plc.Read( "Line.Mixer[1].Recipe" ).Value == "R-17"
            served		= taglist.listing()
    assert differences( TAGS, listed, udts ) == []
    assert set( [ "Program:Cell_1", "Program:Cell_2", "Program:Cell_1.Shift" ] ) <= set( t.TagName for t in listed )
    # The controller's list, and the wide structure's definition, each took more than one reply
    wide			= [ s for s in served.templates.values() if s.name == "Wide" ][0]
    assert sum( len( m.name ) + 20 for m in served.scope() ) > taglist.REPLY_DATA_BYTES
    assert len( wide.definition ) > taglist.REPLY_DATA_BYTES


def symbol_request( instance, program=None ):
    """Get_Instance_Attribute_List for Attributes 1, 2 and 8, as pylogix sends it."""
    path			= ( [ {'symbolic': program} ] if program else [] ) + [
        {'class': 0x6B}, {'instance': instance} ]
    return ( parser.USINT.produce( 0x55 ) + parser.EPATH.produce( {'segment': path} )
             + b''.join( parser.UINT.produce( v ) for v in ( 3, 1, 2, 8 )))


def symbols( send, program=None ):
    """Walk the Symbol Object's list as pylogix does, each request via send( request ) --> reply.
    Returns [(instance, name, symbol type, dimension)] and the replies' statuses."""
    found,statuses,instance	= [],[],0 if program is None else 1
    while True:
        rpy			= send( symbol_request( instance, program ))
        statuses.append( rpy.status )
        if rpy.status not in ( 0x00, 0x06 ):
            break
        raw			= bytes( bytearray( rpy.service_code.data ))
        while raw:
            ins,size		= struct.unpack( '<IH', raw[:6] )
            typ,dim		= struct.unpack( '<HI', raw[6+size:12+size] )
            found.append( ( ins, raw[6:6+size].decode( 'ascii' ), typ, dim ))
            raw			= raw[20+size:]
        if rpy.status == 0x00:
            break
        instance		= found[-1][0] + 1
    return found,statuses


def test_symbol_list_unconnected_and_connected():
    """The Symbol Object answers cpppo's own client, by Unconnected Send and by connected messaging."""
    with simulator( *TAGS ) as address:
        with client.connector( *address, timeout=5.0 ) as conn:
            def unconnected( request ):
                conn.unconnected_send( request=request )
                rpy,_		= client.await_response( conn, timeout=5.0 )
                return rpy.enip.CIP.send_data.CPF.item[1].unconnected_send.request
            controller,statuses	= symbols( unconnected )
            cell_1,_		= symbols( unconnected, "Program:Cell_1" )
            missing,_		= symbols( unconnected, "Program:Cell_9" )
        connection		= client.explicit( *address, timeout=5.0, connection_path=None )
        with connection:
            def connected( request ):
                connection.connected_send( request=request )
                rpy,_		= client.await_response( connection, timeout=5.0 )
                return rpy.enip.CIP.send_data.CPF.item[1].connection_data.request
            assert symbols( connected ) == ( controller, statuses )
            assert symbols( connected, "Program:Cell_1" )[0] == cell_1

    assert statuses[0] == 0x06 and statuses[-1] == 0x00
    names			= [ name for _,name,_,_ in controller ]
    assert set( names ) == set( [ "Line", "Line_Speed", "Counts", "Batch", "Program:Cell_1", "Program:Cell_2",
                                  "Wide" ] + [ "Spare_%02d" % i for i in range( 30 ) ] )
    assert len( names ) == len( set( names ))
    assert [ ins for ins,_,_,_ in controller ] == list( range( 1, len( names ) + 1 ))
    by_name			= dict( ( name, ( typ, dim )) for _,name,typ,dim in controller )
    assert by_name["Line_Speed"] == ( 0xCA, 0 )
    assert by_name["Counts"] == ( 0x2000 | 0xC4, 10 )
    assert by_name["Batch"] == ( 0x8000 | 0x0FCE, 0 )
    assert by_name["Program:Cell_1"] == ( taglist.PROGRAM_SYMBOL, 0 )
    assert by_name["Line"][0] & 0x8000
    assert sorted( name for _,name,_,_ in cell_1 ) == [ "Mode", "Shift" ]
    assert missing == []


def test_symbol_attributes_in_the_order_asked():
    """Get_Instance_Attribute_List answers Attributes 1, 2, 3, 5, 6, 7, 8 and 10 as asked, in any order
    (pycomm3 asks 1, 2, 3, 5, 6, 8, 10), and refuses the whole request if one is not supported."""
    tags			= [ "Line_Speed=REAL", "Counts=DINT[10]", "Batch=LOGIX_STRING", "Line.Station[1].Status.State=INT",
                                    "Line.Station[0].Status.State=INT" ]
    with simulator( *tags ) as address:
        with client.connector( *address, timeout=5.0 ) as conn:
            def send( attributes ):
                conn.unconnected_send( request=parser.USINT.produce( 0x55 ) + parser.EPATH.produce(
                    {'segment': device.parse_path( "@0x6B/0" )} ) + parser.UINT.produce( len( attributes ))
                                       + b''.join( parser.UINT.produce( a ) for a in attributes ))
                rpy,_		= client.await_response( conn, timeout=5.0 )
                return rpy.enip.CIP.send_data.CPF.item[1].unconnected_send.request

            rpy			= send( ( 1, 2, 3, 5, 6, 7, 8, 10 ))
            assert rpy.status == 0x00
            raw			= bytes( bytearray( rpy.service_code.data ))
            found		= {}
            while raw:
                ins,size	= struct.unpack( '<IH', raw[:6] )
                name		= raw[6:6+size].decode( 'ascii' )
                rest		= raw[6+size:]
                typ,addr,obj,ctl,count,dim,_,_,access \
                                = struct.unpack( '<HIIIHIIIB', rest[:29] )
                found[name]	= ( ins, typ, addr, obj, ctl, count, dim, access )
                raw		= rest[29:]
            assert set( found ) == set( [ "Line_Speed", "Counts", "Batch", "Line" ] )
            assert found["Line_Speed"][1] == 0xCA and found["Line_Speed"][5] == 4 and found["Line_Speed"][6] == 0
            assert found["Counts"][1] == 0x2000 | 0xC4 and found["Counts"][5] == 4 and found["Counts"][6] == 10
            assert found["Batch"][5] == parser.LOGIX_STRING.struct_calcsize
            assert found["Line"][1] & 0x8000
            for ins,typ,addr,obj,ctl,count,dim,access in found.values():
                assert ctl & taglist.BASE_TAG and access == 0 and addr != obj
            assert len( set( v[2] for v in found.values() )) == len( found )

            # The order asked is the order answered
            rpy			= send( ( 10, 7, 1 ))
            raw			= bytes( bytearray( rpy.service_code.data ))
            ins,access,count,size = struct.unpack( '<IBHH', raw[:9] )
            name		= raw[9:9+size].decode( 'ascii' )
            assert ( ins, access, count ) == ( found[name][0], 0, found[name][5] )
            assert send( ( 1, 4 ) ).status == 0x14


def test_tags_placed_in_the_symbol_and_template_classes():
    """A Tag placed at an instance of the Template class (0x6C) answers Read Tag and Get_Attribute_List
    there, while the Template class still answers Read Template for its virtual instances (the
    structures).  Get_Instance_Attribute_List goes to the Symbol class even at an instance (0x6B/8)
    holding a placed Tag: it lists the Tags from that instance on."""
    spares			= [ "Spare_%02d=REAL" % i for i in range( 10 ) ]
    with simulator( "Wide.Member_00=DINT", "Wide.Member_01=DINT", "Placed@0x6C/5/1=INT[2]",
                    "Pinned@0x6B/8/1=INT", *spares ) as address:
        with client.connector( *address, timeout=5.0 ) as conn:
            def send( request ):
                conn.unconnected_send( request=request )
                rpy,_		= client.await_response( conn, timeout=5.0 )
                return rpy.enip.CIP.send_data.CPF.item[1].unconnected_send.request

            def unconnected( service, path, payload ):
                return send( parser.USINT.produce( service )
                             + parser.EPATH.produce( {'segment': device.parse_path( path )} ) + payload )

            rpy			= unconnected( 0x4C, "@0x6C/5/1", parser.UINT.produce( 2 ))
            assert ( rpy.status, rpy.read_tag.data ) == ( 0x00, [ 0, 0 ] )
            rpy			= unconnected( 0x03, "@0x6C/5", parser.UINT.produce( 1 ) + parser.UINT.produce( 1 ))
            assert rpy.status == 0x00

            controller,_	= symbols( send )
            wide		= dict( ( name, typ ) for _,name,typ,_ in controller )["Wide"] & 0x0FFF
            # (cpppo's client parses any 0xCC reply as Read Tag, so ask Get_Attribute_List instead)
            rpy			= unconnected( 0x03, "@0x6C/%d" % wide,
                                       parser.UINT.produce( 1 ) + parser.UINT.produce( 1 ))
            assert rpy.status == 0x00

            rpy			= unconnected( 0x55, "@0x6B/8", b''.join(
                parser.UINT.produce( v ) for v in ( 3, 1, 2, 8 )))
            assert rpy.status in ( 0x00, 0x06 )
            assert struct.unpack( '<I', bytes( bytearray( rpy.service_code.data ))[:4] )[0] >= 8


def test_tag_list_follows_the_served_tags():
    """The tag list is built again whenever the served Tags change, even when the symbol table is the
    same dict holding as many Tags (one replaced by another)."""
    device.lookup_reset()
    try:
        obj			= logix.Logix( instance_id=1 )
        for i,( name,typ ) in enumerate( [ ( 'Alpha', parser.INT ), ( 'Beta', parser.DINT ) ] ):
            obj.attribute[str( i+1 )] = device.Attribute( name, typ, default=0 )
        address			= {'class': obj.class_id, 'instance': obj.instance_id}
        device.redirect_tag( 'Alpha', dict( address, attribute=1 ))
        assert [ m.name for m in taglist.listing().scope() ] == [ "Alpha" ]
        del device.symbol[device.canonicalize_tag( 'Alpha' )]
        device.redirect_tag( 'Beta', dict( address, attribute=2 ))
        assert [ m.name for m in taglist.listing().scope() ] == [ "Beta" ]
    finally:
        device.lookup_reset()


def parsed( request ):
    """A request parsed as the simulator parses it: by the Logix Message Router's parser."""
    data			= dotdict()
    with logix.Logix.parser as machine:
        with contextlib.closing( machine.run( source=rememberable( request ), data=data )) as engine:
            for m,s in engine:
                pass
    return data


def test_read_template_in_parts():
    """Read Template (0x4C, like Read Tag) to the Template Object is parsed as Read Template, and a
    reply holding part of the definition says more follows (0x06): a client stopping on success
    would otherwise get a partial definition."""
    listing			= taglist.build( declared( TAGS ))
    wide			= [ s for s in listing.templates.values() if s.name == "Wide" ][0]
    device.lookup_reset()
    taglist.Template( instance_id=0 )	# The class Object, as logix.setup creates it

    def read_template( offset ):
        path			= [ {'class': 0x6C}, {'instance': wide.template} ]
        data			= parsed( parser.USINT.produce( 0x4C ) + parser.EPATH.produce( {'segment': path} )
                                          + parser.UDINT.produce( offset ) + parser.UINT.produce( 0xFFFF ))
        assert data.read_template.offset == offset and 'read_tag' not in data
        return taglist._read_template( data, listing )

    sts,first			= read_template( 0 )
    assert ( sts, len( first )) == ( 0x06, taglist.REPLY_DATA_BYTES )
    sts,rest			= read_template( taglist.REPLY_DATA_BYTES )
    assert sts == 0x00
    assert ( first + rest ).rstrip( b'\x00' ) == wide.definition.rstrip( b'\x00' )
    sts,_			= read_template( len( first + rest ))
    assert sts == 0xFF

    # A Read Tag is still a Read Tag
    data			= parsed( parser.USINT.produce( 0x4C ) + parser.EPATH.produce(
        {'segment': device.parse_path( "Line.Station[1].Status.State" )} ) + parser.UINT.produce( 1 ))
    assert data.read_tag.elements == 1 and 'read_template' not in data
    device.lookup_reset()


@pytest.mark.parametrize( "tags,why", [
    ( [ "A.B=INT", "A.B.C=INT" ],		"no structure" ),
    ( [ "A.B=INT", "A.B=DINT" ],		"another type" ),
    ( [ "A=DINT[4]", "A[2]=DINT" ],		"not the same array" ),
    ( [ "A.B[1].C=INT", "A.B.C=INT" ],		"not the same array" ),
    ( [ "A.S=LOGIX_STRING", "A.S.LEN=DINT" ],	"no structure" ),
] )
def test_inconsistent_tags_make_no_list( tags, why ):
    with pytest.raises( taglist.TagListError, match=why ):
        taglist.build( declared( tags ))


@pytest.mark.parametrize( "tag", [ "Program:P=DINT", "A.B[1,2]=INT", "A[1]=INT[3]", "Text=SSTRING" ] )
def test_tags_with_no_tag_list_form_are_left_out( tag ):
    listing			= taglist.build( declared( [ tag, "Kept=INT" ] ))
    assert [ m.name for m in listing.scope() ] == [ "Kept" ]


@pytest.mark.parametrize( "tags", [ [ "A.B[3]=INT", "A.B=INT" ], [ "A.B=INT", "A.B[3]=INT" ] ] )
def test_bare_array_name_is_the_array_in_either_order( tags ):
    b				= taglist.build( declared( tags )).controller['a'].struct.members['b']
    assert ( b.code, b.dim ) == ( 0xC3, 4 )


def test_inconsistent_server_answers_each_request_with_an_error():
    with simulator( "A.B=INT", "A.B.C=INT" ) as address:
        with client.connector( *address, timeout=5.0 ) as conn:
            conn.unconnected_send( request=symbol_request( 0 ))
            rpy,_		= client.await_response( conn, timeout=5.0 )
            assert rpy.enip.CIP.send_data.CPF.item[1].unconnected_send.request.status == 0x0C
            operations		= client.parse_operations( [ "A.B" ] )
            assert [ val for _,_,_,_,_,val in conn.pipeline( operations=operations ) ] == [ [0] ]
        if has_pylogix:
            with pylogix.PLC( address[0] ) as plc:
                plc.Port	= address[1]
                response	= plc.GetTagList()
                assert response.Status != "Success" and response.Value is None
                assert plc.Read( "A.B" ).Status == "Success"
