#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
IOC关联情报可视化工具
用于生成攻击活动中IOC之间关联关系的可视化图谱
支持Graphviz DOT格式和HTML交互式可视化

改进版本：
- 节点标签完整显示，不截断
- 自动过滤孤立节点
- 核心节点加粗边框+光晕效果
- 边标签默认隐藏，hover显示
- 物理引擎快速稳定或关闭
- 节点形状更直观易懂
"""

import json
import os
from datetime import datetime
from typing import Dict, List, Any, Set, Tuple


class IOCVisualizer:
    """IOC可视化生成器"""
    
    # IOC类型颜色映射 - 更鲜明的配色
    TYPE_COLORS = {
        'domain': '#FF4757',
        'ip': '#2ED573',
        'hash': '#3742FA',
        'email': '#FF6B81',
        'url': '#FFA502',
        'file': '#A55EEA',
        'asn': '#26de81',
        'country': '#4B7BEC',
        'mutex': '#FC427B',
        'registry': '#1E90FF',
        'process': '#FF3838',
        'service': '#00B894',
    }
    
    # IOC类型背景色（用于光晕效果）
    TYPE_GLOW_COLORS = {
        'domain': 'rgba(255, 71, 87, 0.6)',
        'ip': 'rgba(46, 213, 115, 0.6)',
        'hash': 'rgba(55, 66, 250, 0.6)',
        'email': 'rgba(255, 107, 129, 0.6)',
        'url': 'rgba(255, 165, 2, 0.6)',
        'file': 'rgba(165, 94, 234, 0.6)',
        'asn': 'rgba(38, 222, 129, 0.6)',
        'country': 'rgba(75, 123, 236, 0.6)',
    }
    
    # IOC类型形状映射 - 简化为更直观的形状
    # 圆形: 网络相关 (domain, ip, url)
    # 方形: 文件/哈希 (hash, file)
    # 菱形: 身份/通信 (email, asn, country)
    TYPE_SHAPES = {
        'domain': 'dot',
        'ip': 'dot',
        'hash': 'square',
        'email': 'diamond',
        'url': 'dot',
        'file': 'square',
        'asn': 'diamond',
        'country': 'diamond',
        'mutex': 'diamond',
        'registry': 'square',
        'process': 'dot',
        'service': 'diamond',
    }
    
    # IOC类型中文名称
    TYPE_NAMES = {
        'domain': '域名',
        'ip': 'IP地址',
        'hash': '哈希值',
        'email': '邮箱',
        'url': '网址',
        'file': '文件',
        'asn': 'ASN',
        'country': '国家',
        'mutex': '互斥体',
        'registry': '注册表',
        'process': '进程',
        'service': '服务',
    }
    
    # IOC类型图标标记（用于节点标签前缀）
    TYPE_ICONS = {
        'domain': '🌐',
        'ip': '📡',
        'hash': '📄',
        'email': '📧',
        'url': '🔗',
        'file': '📁',
        'asn': '🏢',
        'country': '🌍',
        'mutex': '🔒',
        'registry': '📋',
        'process': '⚙️',
        'service': '🔧',
    }
    
    # IOC类型短标记（备选）
    TYPE_SHORT_LABELS = {
        'domain': '[域]',
        'ip': '[IP]',
        'hash': '[哈]',
        'email': '[邮]',
        'url': '[网]',
        'file': '[文]',
        'asn': '[ASN]',
        'country': '[国]',
        'mutex': '[锁]',
        'registry': '[注]',
        'process': '[进]',
        'service': '[服]',
    }
    
    # 关联关系颜色映射
    RELATION_COLORS = {
        'resolves_to': '#FF4757',
        'connected_to': '#2ED573',
        'communicates_with': '#2ED573',
        'sent_from': '#FF6B81',
        'sent_to': '#FF6B81',
        'downloaded_from': '#3742FA',
        'uploaded_to': '#3742FA',
        'hosted_on': '#FFA502',
        'registered_by': '#A55EEA',
        'belongs_to_asn': '#26de81',
        'located_in': '#4B7BEC',
        'has_malware': '#FF4757',
        'c2_server': '#FF3838',
        'drops': '#3742FA',
        'uses': '#FC427B',
        'related_to': '#636E72',
    }
    
    def __init__(self, data: Dict[str, Any], filter_isolated: bool = True):
        """
        初始化可视化器
        
        Args:
            data: 包含iocs和relations的字典数据
            filter_isolated: 是否过滤孤立节点（没有连线的节点）
        """
        self.raw_iocs = data.get('iocs', [])
        self.raw_relations = data.get('relations', [])
        self.filter_isolated = filter_isolated
        
        # 计算节点连接度
        self.node_degree = self._calculate_node_degree()
        
        # 过滤孤立节点
        if filter_isolated:
            self.iocs, self.relations = self._filter_isolated_nodes()
            # 重新计算过滤后的节点度
            self.node_degree = self._calculate_node_degree()
        else:
            self.iocs = self.raw_iocs
            self.relations = self.raw_relations
        
        # 获取核心节点ID集合
        self.core_node_ids = self._get_core_node_ids()
        
    def _calculate_node_degree(self) -> Dict[int, int]:
        """计算每个节点的连接度"""
        degree = {ioc['id']: 0 for ioc in self.raw_iocs}
        
        for rel in self.raw_relations:
            source = rel.get('source')
            target = rel.get('target')
            if source in degree:
                degree[source] += 1
            if target in degree:
                degree[target] += 1
                
        return degree
    
    def _filter_isolated_nodes(self) -> Tuple[List[Dict], List[Dict]]:
        """
        过滤孤立节点（没有任何连线的节点）
        
        Returns:
            (过滤后的IOC列表, 过滤后的关联关系列表)
        """
        # 找出有连接的节点
        connected_node_ids = set()
        for rel in self.raw_relations:
            source = rel.get('source')
            target = rel.get('target')
            connected_node_ids.add(source)
            connected_node_ids.add(target)
        
        # 过滤IOC
        filtered_iocs = [
            ioc for ioc in self.raw_iocs 
            if ioc['id'] in connected_node_ids
        ]
        
        # 关联关系保持不变（因为它们的两端都在connected_node_ids中）
        filtered_relations = self.raw_relations
        
        isolated_count = len(self.raw_iocs) - len(filtered_iocs)
        if isolated_count > 0:
            print(f"ℹ 已过滤 {isolated_count} 个孤立节点")
            
        return filtered_iocs, filtered_relations
    
    def _get_core_node_ids(self, top_n: int = 5) -> Set[int]:
        """获取核心节点ID集合"""
        sorted_nodes = sorted(
            self.node_degree.items(),
            key=lambda x: x[1],
            reverse=True
        )[:top_n]
        
        return {node_id for node_id, _ in sorted_nodes}
    
    def _is_core_node(self, node_id: int) -> bool:
        """判断是否为核心节点"""
        return node_id in self.core_node_ids
    
    def _get_color(self, ioc_type: str) -> str:
        """获取IOC类型对应的颜色"""
        return self.TYPE_COLORS.get(ioc_type, '#636E72')
    
    def _get_shape(self, ioc_type: str) -> str:
        """获取IOC类型对应的形状"""
        return self.TYPE_SHAPES.get(ioc_type, 'dot')
    
    def _get_type_name(self, ioc_type: str) -> str:
        """获取IOC类型中文名称"""
        return self.TYPE_NAMES.get(ioc_type, ioc_type)
    
    def _get_type_icon(self, ioc_type: str) -> str:
        """获取IOC类型的图标标记"""
        return self.TYPE_ICONS.get(ioc_type, '🔘')
    
    def _get_short_label(self, ioc_type: str) -> str:
        """获取IOC类型的短标记"""
        return self.TYPE_SHORT_LABELS.get(ioc_type, f'[{ioc_type}]')
    
    def _get_relation_color(self, relation_type: str) -> str:
        """获取关联关系对应的颜色"""
        return self.RELATION_COLORS.get(relation_type, '#636E72')
    
    def _calculate_node_size(self, node_id: int) -> int:
        """
        根据节点连接度计算节点大小
        核心节点会更大
        """
        degree = self.node_degree.get(node_id, 1)
        is_core = self._is_core_node(node_id)
        
        min_size = 25
        max_size = 75
        max_degree = max(self.node_degree.values()) if self.node_degree else 1
        
        if max_degree == 1:
            base_size = min_size
        else:
            base_size = min_size + (degree / max_degree) * (max_size - min_size)
        
        # 核心节点额外放大
        if is_core:
            base_size = base_size * 1.3
            
        return int(base_size)
    
    def _get_node_border_width(self, node_id: int) -> int:
        """获取节点边框宽度，核心节点更粗"""
        if self._is_core_node(node_id):
            return 5
        return 2
    
    def generate_dot(self, output_path: str = None) -> str:
        """
        生成Graphviz DOT格式文件
        
        Args:
            output_path: 输出文件路径，如果为None则返回内容字符串
            
        Returns:
            DOT格式内容字符串
        """
        lines = ['digraph IOC_Network {']
        lines.append('    rankdir=LR;')
        lines.append('    overlap=false;')
        lines.append('    splines=true;')
        lines.append('    node [style=filled, fontname="Microsoft YaHei, Arial", fontsize=11];')
        lines.append('    edge [fontname="Microsoft YaHei, Arial", fontsize=10, style=invis];')
        lines.append('')
        
        # 添加节点
        lines.append('    /* 节点定义 */')
        for ioc in self.iocs:
            node_id = ioc['id']
            ioc_type = ioc['type']
            value = ioc['value']
            description = ioc.get('description', '')
            color = self._get_color(ioc_type)
            size = self._calculate_node_size(node_id)
            degree = self.node_degree.get(node_id, 0)
            is_core = self._is_core_node(node_id)
            border_width = self._get_node_border_width(node_id)
            
            # 标签完整显示，不截断
            label = value
            
            # 构建tooltip
            tooltip = f"类型: {self._get_type_name(ioc_type)}\\n值: {value}\\n连接数: {degree}"
            if description:
                tooltip += f"\\n描述: {description}"
            if is_core:
                tooltip += "\\n⚠ 核心节点"
            
            # 核心节点使用penwidth和peripheries来突出显示
            if is_core:
                lines.append(f'    n{node_id} [label="{label}", color="#000000", fillcolor="{color}", tooltip="{tooltip}", width={size/10}, height={size/10}, penwidth={border_width}, peripheries=2];')
            else:
                lines.append(f'    n{node_id} [label="{label}", color="#333333", fillcolor="{color}", tooltip="{tooltip}", width={size/10}, height={size/10}, penwidth={border_width}];')
        
        lines.append('')
        
        # 添加边（标签只在tooltip中显示）
        lines.append('    /* 关联关系定义 */')
        for idx, rel in enumerate(self.relations):
            source = rel['source']
            target = rel['target']
            rel_type = rel.get('type', 'related_to')
            description = rel.get('description', '')
            color = self._get_relation_color(rel_type)
            
            # 边的标签只在tooltip中，不显示在图上
            tooltip = f"关系: {rel_type}"
            if description:
                tooltip += f"\\n{description}"
            
            lines.append(f'    n{source} -> n{target} [label="", color="{color}", tooltip="{tooltip}", arrowsize=0.8, fontsize=0];')
        
        lines.append('}')
        
        dot_content = '\n'.join(lines)
        
        if output_path:
            with open(output_path, 'w', encoding='utf-8') as f:
                f.write(dot_content)
            print(f"✓ DOT文件已生成: {output_path}")
            
        return dot_content
    
    def generate_html(self, output_path: str = None) -> str:
        """
        生成HTML交互式可视化文件
        使用vis.js库创建交互式网络图
        
        改进特性：
        - 节点标签完整显示，不截断
        - 核心节点加粗边框+光晕效果
        - 边标签默认隐藏，hover显示
        - 物理引擎快速稳定
        """
        # 构建节点数据
        nodes_data = []
        for ioc in self.iocs:
            node_id = ioc['id']
            ioc_type = ioc['type']
            value = ioc['value']
            description = ioc.get('description', '')
            color = self._get_color(ioc_type)
            shape = self._get_shape(ioc_type)
            size = self._calculate_node_size(node_id)
            degree = self.node_degree.get(node_id, 0)
            is_core = self._is_core_node(node_id)
            border_width = self._get_node_border_width(node_id)
            
            # 标签完整显示，不截断，添加类型图标前缀
            type_icon = self._get_type_icon(ioc_type)
            label = f'{type_icon} {value}'
            
            # 构建tooltip HTML
            type_name = self._get_type_name(ioc_type)
            tooltip_parts = [
                f'<b>类型:</b> {type_name} ({ioc_type})<br>',
                f'<b>值:</b> {value}<br>',
            ]
            if description:
                tooltip_parts.append(f'<b>描述:</b> {description}<br>')
            tooltip_parts.append(f'<b>连接数:</b> {degree}')
            if is_core:
                tooltip_parts.append('<br><span style="color: #FF4757;"><b>⚠ 核心节点</b></span>')
            tooltip = ''.join(tooltip_parts)
            
            # 构建节点颜色配置
            if is_core:
                # 核心节点：金色边框，更深的阴影
                node_color = {
                    'border': '#FFD700',
                    'background': color,
                    'hover': {
                        'border': '#FF6B6B',
                        'background': color
                    },
                    'highlight': {
                        'border': '#FFD700',
                        'background': color
                    }
                }
            else:
                node_color = {
                    'border': '#2C3E50',
                    'background': color,
                    'hover': {
                        'border': '#3498DB',
                        'background': color
                    },
                    'highlight': {
                        'border': '#3498DB',
                        'background': color
                    }
                }
            
            # 构建字体配置 - 核心节点字体加粗
            font_config = {
                'size': 12,
                'color': '#2C3E50'
            }
            if is_core:
                font_config['bold'] = True
                font_config['size'] = 13
            
            # 构建shadow配置 - 核心节点使用金色光晕效果
            if is_core:
                # 核心节点：金色光晕，更大的阴影尺寸
                shadow_config = {
                    'enabled': True,
                    'color': 'rgba(255, 215, 0, 0.6)',
                    'size': 25,
                    'x': 0,
                    'y': 0
                }
                # 核心节点额外放大
                size = int(size * 1.5)
            else:
                # 非核心节点：轻微阴影或无阴影
                shadow_config = {
                    'enabled': False,
                    'color': 'rgba(0, 0, 0, 0.2)',
                    'size': 8,
                    'x': 3,
                    'y': 3
                }
            
            node = {
                'id': node_id,
                'label': label,
                'title': tooltip,
                'color': node_color,
                'shape': shape,
                'size': size,
                'borderWidth': border_width,
                'borderWidthSelected': border_width + 2,
                'shadow': shadow_config,
                'font': font_config,
                'isCore': is_core,
                'degree': degree
            }
            nodes_data.append(node)
        
        # 构建边数据 - 标签默认隐藏
        edges_data = []
        for idx, rel in enumerate(self.relations):
            source = rel['source']
            target = rel['target']
            rel_type = rel.get('type', 'related_to')
            description = rel.get('description', '')
            color = self._get_relation_color(rel_type)
            
            # 构建tooltip
            tooltip_parts = [f'<b>关系类型:</b> {rel_type}']
            if description:
                tooltip_parts.append(f'<br><b>描述:</b> {description}')
            tooltip = ''.join(tooltip_parts)
            
            # 边的配置：默认不显示标签，只在tooltip中
            # 但保留label信息以便hover时可以显示
            edge = {
                'id': idx,
                'from': source,
                'to': target,
                'label': '',
                'title': tooltip,
                'color': {
                    'color': color,
                    'hover': '#3498DB',
                    'highlight': '#3498DB',
                    'opacity': 0.8
                },
                'arrows': 'to',
                'font': {
                    'size': 0,
                    'align': 'middle'
                },
                'smooth': {
                    'type': 'continuous',
                    'forceDirection': 'none'
                },
                'width': 2,
                'hoverWidth': 4,
                'selectionWidth': 4,
                'relationType': rel_type
            }
            edges_data.append(edge)
        
        # 统计信息
        stats = {
            'node_count': len(self.iocs),
            'edge_count': len(self.relations),
            'generated_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'core_nodes': self._get_core_nodes(),
            'filtered_isolated': self.filter_isolated
        }
        
        # 构建HTML模板
        html_content = self._build_html_template(nodes_data, edges_data, stats)
        
        if output_path:
            with open(output_path, 'w', encoding='utf-8') as f:
                f.write(html_content)
            print(f"✓ HTML文件已生成: {output_path}")
            
        return html_content
    
    def _get_core_nodes(self, top_n: int = 5) -> List[Dict]:
        """
        获取核心节点（连接度最高的节点）
        
        Args:
            top_n: 返回前N个核心节点
            
        Returns:
            核心节点列表
        """
        sorted_nodes = sorted(
            self.node_degree.items(),
            key=lambda x: x[1],
            reverse=True
        )[:top_n]
        
        core_nodes = []
        for node_id, degree in sorted_nodes:
            ioc = next((i for i in self.iocs if i['id'] == node_id), None)
            if ioc:
                core_nodes.append({
                    'id': node_id,
                    'value': ioc['value'],
                    'type': ioc['type'],
                    'type_name': self._get_type_name(ioc['type']),
                    'degree': degree,
                    'description': ioc.get('description', ''),
                    'color': self._get_color(ioc['type'])
                })
                
        return core_nodes
    
    def _build_html_template(self, nodes_data: List[Dict], edges_data: List[Dict], stats: Dict) -> str:
        """构建HTML模板"""
        
        nodes_json = json.dumps(nodes_data, ensure_ascii=False, indent=2)
        edges_json = json.dumps(edges_data, ensure_ascii=False, indent=2)
        core_nodes_json = json.dumps(stats['core_nodes'], ensure_ascii=False, indent=2)
        
        return f'''<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>IOC关联情报分析图谱</title>
    <script type="text/javascript" src="https://cdnjs.cloudflare.com/ajax/libs/vis/4.21.0/vis.min.js"></script>
    <link href="https://cdnjs.cloudflare.com/ajax/libs/vis/4.21.0/vis.min.css" rel="stylesheet" type="text/css" />
    <style>
        * {{
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }}
        body {{
            font-family: 'Microsoft YaHei', 'Segoe UI', Arial, sans-serif;
            background: linear-gradient(135deg, #0f0c29 0%, #302b63 50%, #24243e 100%);
            color: #fff;
            min-height: 100vh;
        }}
        #header {{
            padding: 20px 30px;
            background: rgba(0, 0, 0, 0.4);
            border-bottom: 1px solid rgba(255, 255, 255, 0.1);
        }}
        #header h1 {{
            font-size: 28px;
            font-weight: 600;
            margin-bottom: 10px;
            background: linear-gradient(90deg, #00d2ff, #3a7bd5);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            background-clip: text;
        }}
        #header .stats {{
            display: flex;
            gap: 30px;
            font-size: 14px;
            color: rgba(255, 255, 255, 0.8);
            flex-wrap: wrap;
        }}
        #header .stats strong {{
            color: #00d2ff;
            font-size: 16px;
        }}
        #main-container {{
            display: flex;
            height: calc(100vh - 120px);
        }}
        #network {{
            flex: 1;
            background: linear-gradient(135deg, #f5f7fa 0%, #e4e8ec 100%);
            margin: 15px;
            border-radius: 12px;
            box-shadow: 0 8px 32px rgba(0, 0, 0, 0.3);
            border: 1px solid rgba(255, 255, 255, 0.2);
        }}
        #sidebar {{
            width: 340px;
            background: rgba(0, 0, 0, 0.3);
            margin: 15px;
            padding: 20px;
            border-radius: 12px;
            overflow-y: auto;
            border: 1px solid rgba(255, 255, 255, 0.1);
        }}
        #sidebar::-webkit-scrollbar {{
            width: 6px;
        }}
        #sidebar::-webkit-scrollbar-track {{
            background: rgba(255, 255, 255, 0.05);
            border-radius: 3px;
        }}
        #sidebar::-webkit-scrollbar-thumb {{
            background: rgba(255, 255, 255, 0.2);
            border-radius: 3px;
        }}
        .section {{
            margin-bottom: 25px;
        }}
        .section h3 {{
            font-size: 16px;
            font-weight: 600;
            margin-bottom: 15px;
            padding-bottom: 8px;
            border-bottom: 2px solid rgba(0, 210, 255, 0.5);
            color: #00d2ff;
        }}
        #controls {{
            display: flex;
            flex-wrap: wrap;
            gap: 8px;
        }}
        .btn {{
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            border: none;
            color: white;
            padding: 10px 14px;
            border-radius: 8px;
            cursor: pointer;
            font-size: 12px;
            font-weight: 500;
            transition: all 0.3s ease;
            box-shadow: 0 4px 15px rgba(102, 126, 234, 0.3);
        }}
        .btn:hover {{
            transform: translateY(-2px);
            box-shadow: 0 6px 20px rgba(102, 126, 234, 0.4);
        }}
        .btn:active {{
            transform: translateY(0);
        }}
        .btn-secondary {{
            background: linear-gradient(135deg, #636E72 0%, #2D3436 100%);
            box-shadow: 0 4px 15px rgba(99, 110, 114, 0.3);
        }}
        #node-info {{
            background: rgba(255, 255, 255, 0.05);
            padding: 15px;
            border-radius: 8px;
            border: 1px solid rgba(255, 255, 255, 0.1);
        }}
        #node-info h4 {{
            margin-bottom: 10px;
            color: #00d2ff;
        }}
        #node-details {{
            font-size: 13px;
            line-height: 1.8;
            color: rgba(255, 255, 255, 0.9);
            word-break: break-all;
        }}
        .legend-grid {{
            display: grid;
            grid-template-columns: 1fr;
            gap: 6px;
        }}
        .legend-item {{
            display: flex;
            align-items: center;
            font-size: 12px;
            padding: 6px 8px;
            background: rgba(255, 255, 255, 0.03);
            border-radius: 6px;
            transition: background 0.2s;
        }}
        .legend-item:hover {{
            background: rgba(255, 255, 255, 0.08);
        }}
        .legend-color {{
            width: 16px;
            height: 16px;
            margin-right: 10px;
            border-radius: 4px;
            flex-shrink: 0;
            border: 1px solid rgba(0,0,0,0.2);
        }}
        .legend-shape {{
            width: 16px;
            height: 16px;
            margin-right: 10px;
            display: flex;
            align-items: center;
            justify-content: center;
            flex-shrink: 0;
        }}
        .core-node {{
            background: linear-gradient(135deg, rgba(255, 71, 87, 0.15), rgba(255, 215, 0, 0.1));
            padding: 12px;
            border-radius: 8px;
            margin-bottom: 10px;
            border-left: 4px solid #FFD700;
            cursor: pointer;
            transition: all 0.3s ease;
        }}
        .core-node:hover {{
            background: linear-gradient(135deg, rgba(255, 71, 87, 0.25), rgba(255, 215, 0, 0.15));
            transform: translateX(5px);
        }}
        .core-node .rank {{
            display: inline-flex;
            align-items: center;
            justify-content: center;
            background: linear-gradient(135deg, #FFD700, #FFA502);
            color: #2C3E50;
            width: 24px;
            height: 24px;
            border-radius: 50%;
            text-align: center;
            line-height: 24px;
            font-weight: bold;
            font-size: 12px;
            margin-right: 8px;
            box-shadow: 0 2px 8px rgba(255, 215, 0, 0.4);
        }}
        .core-node .value {{
            font-weight: 600;
            font-size: 12px;
            word-break: break-all;
            color: #fff;
        }}
        .core-node .meta {{
            font-size: 11px;
            color: rgba(255, 255, 255, 0.7);
            margin-top: 4px;
        }}
        .search-box {{
            margin-bottom: 15px;
        }}
        .search-box input {{
            width: 100%;
            padding: 10px 15px;
            border: 1px solid rgba(255, 255, 255, 0.2);
            border-radius: 8px;
            background: rgba(255, 255, 255, 0.05);
            color: white;
            font-size: 13px;
            transition: all 0.3s;
        }}
        .search-box input:focus {{
            outline: none;
            border-color: #00d2ff;
            background: rgba(255, 255, 255, 0.08);
        }}
        .search-box input::placeholder {{
            color: rgba(255, 255, 255, 0.5);
        }}
        .highlight-info {{
            font-size: 12px;
            color: #FFEAA7;
            margin-top: 5px;
            display: none;
        }}
        .shape-legend {{
            display: flex;
            align-items: center;
            gap: 10px;
            margin-bottom: 8px;
        }}
        .shape-example {{
            width: 30px;
            height: 30px;
            display: flex;
            align-items: center;
            justify-content: center;
        }}
        .shape-circle {{
            width: 20px;
            height: 20px;
            background: linear-gradient(135deg, #FF4757, #FF6B81);
            border-radius: 50%;
            border: 2px solid #2C3E50;
        }}
        .shape-square {{
            width: 18px;
            height: 18px;
            background: linear-gradient(135deg, #3742FA, #5352ED);
            border-radius: 3px;
            border: 2px solid #2C3E50;
        }}
        .shape-diamond {{
            width: 16px;
            height: 16px;
            background: linear-gradient(135deg, #FF6B81, #A55EEA);
            transform: rotate(45deg);
            border: 2px solid #2C3E50;
        }}
        .core-badge {{
            display: inline-block;
            background: linear-gradient(135deg, #FFD700, #FFA502);
            color: #2C3E50;
            padding: 2px 8px;
            border-radius: 10px;
            font-size: 10px;
            font-weight: bold;
            margin-left: 5px;
        }}
        .toggle-label {{
            display: flex;
            align-items: center;
            font-size: 12px;
            margin-top: 10px;
            cursor: pointer;
        }}
        .toggle-label input {{
            margin-right: 8px;
        }}
    </style>
</head>
<body>
    <div id="header">
        <h1>🔍 IOC关联情报分析图谱</h1>
        <div class="stats">
            <span>📊 节点数: <strong>{stats['node_count']}</strong></span>
            <span>🔗 连接数: <strong>{stats['edge_count']}</strong></span>
            <span>⭐ 核心节点: <strong>{len(stats['core_nodes'])}</strong></span>
            <span>🕐 生成时间: <strong>{stats['generated_at']}</strong></span>
            {f'<span style="color: #2ED573;">✓ 已过滤孤立节点</span>' if stats['filtered_isolated'] else ''}
        </div>
    </div>
    
    <div id="main-container">
        <div id="network"></div>
        
        <div id="sidebar">
            <div class="section">
                <h3>🔎 搜索节点</h3>
                <div class="search-box">
                    <input type="text" id="search-input" placeholder="输入IOC值或类型进行搜索... (Ctrl+F)">
                    <div class="highlight-info" id="highlight-info">已高亮显示匹配节点</div>
                </div>
            </div>
            
            <div class="section">
                <h3>⚙️ 操作控制</h3>
                <div id="controls">
                    <button class="btn" onclick="resetView()">🔄 重置</button>
                    <button class="btn" onclick="zoomIn()">🔍+</button>
                    <button class="btn" onclick="zoomOut()">🔍-</button>
                    <button class="btn" onclick="fitToScreen()">📐 适应</button>
                    <button class="btn btn-secondary" onclick="togglePhysics()">⚡ 物理</button>
                    <button class="btn btn-secondary" onclick="clearSearch()">❌ 清除</button>
                </div>
                <label class="toggle-label">
                    <input type="checkbox" id="showEdgeLabels" onchange="toggleEdgeLabels(this.checked)">
                    显示边标签
                </label>
            </div>
            
            <div class="section">
                <h3>📋 节点详情</h3>
                <div id="node-info">
                    <h4>当前选中</h4>
                    <div id="node-details">点击图中的节点查看详细信息</div>
                </div>
            </div>
            
            <div class="section">
                <h3>⭐ 核心节点 (Top 5)</h3>
                <div id="core-nodes">
                    <!-- 核心节点将通过JS动态生成 -->
                </div>
            </div>
            
            <div class="section">
                <h3>🎯 节点类型图标说明</h3>
                <div class="legend-grid">
                    <div class="legend-item">
                        <span style="font-size: 18px;">🌐</span>
                        <span style="font-size: 12px;"><strong>domain</strong> (域名)</span>
                    </div>
                    <div class="legend-item">
                        <span style="font-size: 18px;">📡</span>
                        <span style="font-size: 12px;"><strong>ip</strong> (IP地址)</span>
                    </div>
                    <div class="legend-item">
                        <span style="font-size: 18px;">📄</span>
                        <span style="font-size: 12px;"><strong>hash</strong> (哈希值)</span>
                    </div>
                    <div class="legend-item">
                        <span style="font-size: 18px;">📧</span>
                        <span style="font-size: 12px;"><strong>email</strong> (邮箱)</span>
                    </div>
                    <div class="legend-item">
                        <span style="font-size: 18px;">🔗</span>
                        <span style="font-size: 12px;"><strong>url</strong> (网址)</span>
                    </div>
                    <div class="legend-item">
                        <span style="font-size: 18px;">🏢</span>
                        <span style="font-size: 12px;"><strong>asn</strong> (自治系统号)</span>
                    </div>
                    <div class="legend-item">
                        <span style="font-size: 18px;">🌍</span>
                        <span style="font-size: 12px;"><strong>country</strong> (国家)</span>
                    </div>
                </div>
                <div style="margin-top: 10px; padding: 8px; background-color: rgba(255, 215, 0, 0.1); border: 1px solid #FFD700; border-radius: 4px;">
                    <span style="font-size: 12px; color: #B8860B;">
                        <strong>✨ 核心节点</strong>: 金色光晕 + 较大尺寸 + 加粗边框
                    </span>
                </div>
            </div>
            
            <div class="section">
                <h3>🎨 IOC类型颜色</h3>
                <div class="legend-grid">
                    <div class="legend-item">
                        <div class="legend-color" style="background-color: #FF4757;"></div>
                        <span>域名</span>
                    </div>
                    <div class="legend-item">
                        <div class="legend-color" style="background-color: #2ED573;"></div>
                        <span>IP地址</span>
                    </div>
                    <div class="legend-item">
                        <div class="legend-color" style="background-color: #3742FA;"></div>
                        <span>哈希值</span>
                    </div>
                    <div class="legend-item">
                        <div class="legend-color" style="background-color: #FF6B81;"></div>
                        <span>邮箱</span>
                    </div>
                    <div class="legend-item">
                        <div class="legend-color" style="background-color: #FFA502;"></div>
                        <span>网址</span>
                    </div>
                    <div class="legend-item">
                        <div class="legend-color" style="background-color: #26de81;"></div>
                        <span>ASN</span>
                    </div>
                    <div class="legend-item">
                        <div class="legend-color" style="background-color: #4B7BEC;"></div>
                        <span>国家</span>
                    </div>
                </div>
            </div>
            
            <div class="section">
                <h3>🔗 关联关系图例</h3>
                <div class="legend-grid">
                    <div class="legend-item">
                        <div class="legend-color" style="background-color: #FF4757;"></div>
                        <span>resolves_to (解析到)</span>
                    </div>
                    <div class="legend-item">
                        <div class="legend-color" style="background-color: #2ED573;"></div>
                        <span>connected_to (连接)</span>
                    </div>
                    <div class="legend-item">
                        <div class="legend-color" style="background-color: #FF3838;"></div>
                        <span>c2_server (C2服务器)</span>
                    </div>
                    <div class="legend-item">
                        <div class="legend-color" style="background-color: #3742FA;"></div>
                        <span>drops (释放)</span>
                    </div>
                    <div class="legend-item">
                        <div class="legend-color" style="background-color: #FFA502;"></div>
                        <span>hosted_on (托管)</span>
                    </div>
                    <div class="legend-item">
                        <div class="legend-color" style="background-color: #26de81;"></div>
                        <span>belongs_to_asn (属于ASN)</span>
                    </div>
                    <div class="legend-item">
                        <div class="legend-color" style="background-color: #4B7BEC;"></div>
                        <span>located_in (位于)</span>
                    </div>
                </div>
            </div>
        </div>
    </div>

    <script type="text/javascript">
        var nodesData = {nodes_json};
        var edgesData = {edges_json};
        var coreNodes = {core_nodes_json};
        
        var originalNodes = JSON.parse(JSON.stringify(nodesData));
        var originalEdges = JSON.parse(JSON.stringify(edgesData));
        
        var nodes = new vis.DataSet(nodesData);
        var edges = new vis.DataSet(edgesData);
        
        var container = document.getElementById('network');
        var data = {{
            nodes: nodes,
            edges: edges
        }};
        
        var options = {{
            nodes: {{
                borderWidth: 2,
                borderWidthSelected: 5,
                shadow: {{
                    enabled: true,
                    color: 'rgba(0,0,0,0.3)',
                    size: 10,
                    x: 5,
                    y: 5
                }},
                opacity: 1.0,
                scaling: {{
                    min: 15,
                    max: 80,
                    label: {{
                        enabled: true,
                        min: 10,
                        max: 24,
                        maxVisible: 30,
                        drawThreshold: 5
                    }}
                }},
                font: {{
                    size: 12,
                    color: '#2C3E50',
                    strokeWidth: 3,
                    strokeColor: '#ffffff'
                }}
            }},
            edges: {{
                width: 2,
                shadow: false,
                smooth: {{
                    type: 'continuous',
                    forceDirection: 'none',
                    roundness: 0.5
                }},
                color: {{
                    opacity: 0.8
                }},
                arrows: {{
                    to: {{
                        enabled: true,
                        scaleFactor: 0.6
                    }}
                }},
                font: {{
                    size: 0,
                    align: 'middle'
                }},
                hoverWidth: 0.5,
                selectionWidth: 1
            }},
            interaction: {{
                hover: true,
                tooltipDelay: 100,
                hideEdgesOnDrag: false,
                hideNodesOnDrag: false,
                navigationButtons: true,
                keyboard: true,
                multiselect: false
            }},
            physics: {{
                enabled: false,
                barnesHut: {{
                    gravitationalConstant: -4000,
                    centralGravity: 0.5,
                    springLength: 200,
                    springConstant: 0.05,
                    damping: 0.1,
                    avoidOverlap: 0.2
                }},
                forceAtlas2Based: {{
                    gravitationalConstant: -50,
                    centralGravity: 0.01,
                    springConstant: 0.08,
                    springLength: 100,
                    damping: 0.4
                }},
                stabilization: {{
                    enabled: true,
                    iterations: 500,
                    updateInterval: 100,
                    onlyDynamicEdges: false
                }}
            }},
            layout: {{
                improvedLayout: true,
                hierarchical: {{
                    enabled: false
                }}
            }}
        }};

        var network = new vis.Network(container, data, options);
        
        function renderCoreNodes() {{
            var coreNodesDiv = document.getElementById('core-nodes');
            var html = '';
            coreNodes.forEach(function(node, index) {{
                html += '<div class="core-node" onclick="focusNode(' + node.id + ')">';
                html += '<span class="rank">' + (index + 1) + '</span>';
                html += '<span class="value">' + node.value + '</span>';
                html += '<div class="meta">类型: ' + node.type_name + ' | 连接数: ' + node.degree + '</div>';
                if (node.description) {{
                    html += '<div class="meta" style="margin-top: 4px;">' + node.description + '</div>';
                }}
                html += '</div>';
            }});
            coreNodesDiv.innerHTML = html;
        }}
        
        renderCoreNodes();
        
        function focusNode(nodeId) {{
            network.focus(nodeId, {{
                scale: 2.0,
                animation: {{
                    duration: 1500,
                    easingFunction: 'easeInOutQuad'
                }}
            }});
            var event = {{
                nodes: [nodeId]
            }};
            handleNodeClick(event);
        }}
        
        network.on('click', handleNodeClick);
        
        function handleNodeClick(params) {{
            if (params.nodes.length > 0) {{
                var nodeId = params.nodes[0];
                var node = nodes.get(nodeId);
                var details = document.getElementById('node-details');
                
                var connectedNodes = network.getConnectedNodes(nodeId);
                var connectedEdges = network.getConnectedEdges(nodeId);
                
                var html = '<strong style="color: #00d2ff; font-size: 14px;">' + node.label + '</strong>';
                if (node.isCore) {{
                    html += ' <span class="core-badge">⭐ 核心节点</span>';
                }}
                html += '<br><br>';
                html += '<strong>ID:</strong> ' + node.id + '<br>';
                html += '<strong>类型:</strong> ' + (node.title ? node.title.split('类型:</b> ')[1].split('<')[0] : '未知') + '<br>';
                html += '<strong>连接数:</strong> ' + (node.degree || connectedNodes.length) + '<br>';
                html += '<strong>连接节点:</strong> ' + connectedNodes.length + ' 个<br>';
                html += '<strong>连接边:</strong> ' + connectedEdges.length + ' 条<br><br>';
                
                if (node.title) {{
                    html += '<strong>详细信息:</strong><br>';
                    html += node.title;
                }}
                
                details.innerHTML = html;
            }}
        }}
        
        var searchInput = document.getElementById('search-input');
        var highlightInfo = document.getElementById('highlight-info');
        var searchTimeout = null;
        
        searchInput.addEventListener('input', function() {{
            if (searchTimeout) {{
                clearTimeout(searchTimeout);
            }}
            searchTimeout = setTimeout(performSearch, 300);
        }});
        
        function performSearch() {{
            var query = searchInput.value.trim().toLowerCase();
            
            if (!query) {{
                clearSearch();
                return;
            }}
            
            var matchedNodeIds = [];
            var updates = [];
            
            originalNodes.forEach(function(node) {{
                var matches = false;
                
                if (node.label.toLowerCase().indexOf(query) !== -1) {{
                    matches = true;
                }}
                if (node.title && node.title.toLowerCase().indexOf(query) !== -1) {{
                    matches = true;
                }}
                
                if (matches) {{
                    matchedNodeIds.push(node.id);
                    updates.push({{
                        id: node.id,
                        color: {{
                            border: '#FFD700',
                            background: '#FFFACD'
                        }},
                        borderWidth: 5,
                        shadow: true
                    }});
                }} else {{
                    updates.push({{
                        id: node.id,
                        opacity: 0.3
                    }});
                }}
            }});
            
            if (matchedNodeIds.length > 0) {{
                nodes.update(updates);
                highlightInfo.style.display = 'block';
                highlightInfo.textContent = '找到 ' + matchedNodeIds.length + ' 个匹配节点';
                
                network.focus(matchedNodeIds[0], {{
                    scale: 1.5,
                    animation: {{
                        duration: 1000
                    }}
                }});
            }} else {{
                highlightInfo.style.display = 'block';
                highlightInfo.textContent = '未找到匹配节点';
            }}
        }}
        
        function clearSearch() {{
            searchInput.value = '';
            highlightInfo.style.display = 'none';
            
            var updates = originalNodes.map(function(node) {{
                return {{
                    id: node.id,
                    color: node.color,
                    borderWidth: node.borderWidth,
                    opacity: 1.0,
                    shadow: node.shadow
                }};
            }});
            nodes.update(updates);
            fitToScreen();
        }}
        
        function resetView() {{
            network.fit({{animation: true}});
            clearSearch();
        }}
        
        function zoomIn() {{
            var scale = network.getScale();
            network.moveTo({{
                scale: scale * 1.5,
                animation: true
            }});
        }}
        
        function zoomOut() {{
            var scale = network.getScale();
            network.moveTo({{
                scale: scale * 0.7,
                animation: true
            }});
        }}
        
        function fitToScreen() {{
            network.fit({{
                nodes: nodes.getIds(),
                animation: {{
                    duration: 1000,
                    easingFunction: 'easeInOutQuad'
                }}
            }});
        }}
        
        function togglePhysics() {{
            var physicsEnabled = network.physics.physicsEnabled;
            network.setOptions({{
                physics: {{
                    enabled: !physicsEnabled
                }}
            }});
            if (!physicsEnabled) {{
                network.startSimulation();
            }} else {{
                network.stopSimulation();
            }}
        }}
        
        function toggleEdgeLabels(show) {{
            var edgeUpdates = [];
            originalEdges.forEach(function(edge) {{
                edgeUpdates.push({{
                    id: edge.id,
                    font: {{
                        size: show ? 10 : 0,
                        align: 'middle'
                    }},
                    label: show ? (edge.relationType || '') : ''
                }});
            }});
            edges.update(edgeUpdates);
        }}
        
        document.addEventListener('keydown', function(e) {{
            if (e.key === 'Escape') {{
                clearSearch();
            }} else if (e.key === 'f' && (e.ctrlKey || e.metaKey)) {{
                e.preventDefault();
                searchInput.focus();
            }}
        }});
        
        setTimeout(function() {{
            fitToScreen();
        }}, 500);
    </script>
</body>
</html>'''
    
    def generate_report(self, output_path: str = None) -> str:
        """
        生成分析报告
        
        Args:
            output_path: 输出文件路径
            
        Returns:
            报告内容
        """
        core_nodes = self._get_core_nodes()
        
        report_lines = [
            "=" * 60,
            "IOC关联情报分析报告",
            "=" * 60,
            "",
            f"生成时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            "",
            "-" * 60,
            "一、统计概览",
            "-" * 60,
            "",
            f"  总节点数: {len(self.iocs)}",
            f"  总连接数: {len(self.relations)}",
            f"  已过滤孤立节点: {'是' if self.filter_isolated else '否'}",
            "",
            "-" * 60,
            "二、节点类型分布",
            "-" * 60,
            "",
        ]
        
        type_counts = {}
        for ioc in self.iocs:
            ioc_type = ioc['type']
            type_counts[ioc_type] = type_counts.get(ioc_type, 0) + 1
        
        for ioc_type, count in sorted(type_counts.items(), key=lambda x: x[1], reverse=True):
            type_name = self._get_type_name(ioc_type)
            report_lines.append(f"  {type_name} ({ioc_type}): {count} 个")
        
        report_lines.extend([
            "",
            "-" * 60,
            "三、核心节点分析 (按连接度排序 - Top 5)",
            "-" * 60,
            "",
        ])
        
        for idx, node in enumerate(core_nodes, 1):
            report_lines.extend([
                f"  {idx}. {node['value']}",
                f"     类型: {node['type_name']} ({node['type']})",
                f"     连接数: {node['degree']}",
                f"     描述: {node['description']}",
                f"     ⭐ 核心节点",
                ""
            ])
        
        report_lines.extend([
            "-" * 60,
            "四、关联关系类型分布",
            "-" * 60,
            "",
        ])
        
        rel_counts = {}
        for rel in self.relations:
            rel_type = rel.get('type', 'related_to')
            rel_counts[rel_type] = rel_counts.get(rel_type, 0) + 1
        
        for rel_type, count in sorted(rel_counts.items(), key=lambda x: x[1], reverse=True):
            report_lines.append(f"  {rel_type}: {count} 次")
        
        report_lines.extend([
            "",
            "=" * 60,
            "报告结束",
            "=" * 60,
        ])
        
        report_content = '\n'.join(report_lines)
        
        if output_path:
            with open(output_path, 'w', encoding='utf-8') as f:
                f.write(report_content)
            print(f"✓ 分析报告已生成: {output_path}")
            
        return report_content


def generate_sample_data() -> Dict[str, Any]:
    """
    生成示例IOC数据（包含30+个节点和丰富的关联关系）
    模拟一个复杂的APT攻击场景
    """
    
    iocs = [
        {"id": 0, "type": "domain", "value": "malicious-c2-server.com", "description": "主要C2服务器，用于远程控制和数据外泄", "metadata": {}},
        {"id": 1, "type": "domain", "value": "backup-c2-domain.net", "description": "备用C2服务器，当主服务器不可用时使用", "metadata": {}},
        {"id": 2, "type": "domain", "value": "cdn-malicious-distribution.org", "description": "恶意软件分发CDN，用于传播payload", "metadata": {}},
        
        {"id": 3, "type": "ip", "value": "192.168.1.100", "description": "C2服务器IP，位于已知恶意IP列表中", "metadata": {}},
        {"id": 4, "type": "ip", "value": "10.0.0.55", "description": "备用C2 IP地址", "metadata": {}},
        {"id": 5, "type": "ip", "value": "172.16.0.88", "description": "恶意软件分发服务器IP", "metadata": {}},
        {"id": 6, "type": "ip", "value": "203.0.113.42", "description": "Tor出口节点IP，用于匿名通信", "metadata": {}},
        {"id": 7, "type": "ip", "value": "198.51.100.77", "description": "代理服务器IP，用于隐藏真实来源", "metadata": {}},
        {"id": 8, "type": "ip", "value": "192.0.2.15", "description": "数据外泄目标服务器IP", "metadata": {}},
        
        {"id": 9, "type": "hash", "value": "a1b2c3d4e5f67890abcdef1234567890123456789abcdef0123456789abcdef", "description": "Emotet主程序SHA256哈希", "metadata": {}},
        {"id": 10, "type": "hash", "value": "b2c3d4e5f67890abcdef1234567890123456789abcdef0123456789abcde0", "description": "Emotet加载器DLL SHA256", "metadata": {}},
        {"id": 11, "type": "hash", "value": "c3d4e5f67890abcdef1234567890123456789abcdef0123456789abcdef1", "description": "TrickBot银行木马SHA256", "metadata": {}},
        {"id": 12, "type": "hash", "value": "d4e5f67890abcdef1234567890123456789abcdef0123456789abcdef2", "description": "Ryuk勒索软件加密器SHA256", "metadata": {}},
        {"id": 13, "type": "hash", "value": "e5f67890abcdef1234567890123456789abcdef0123456789abcdef3", "description": "信息窃取模块（浏览器密码）SHA256", "metadata": {}},
        {"id": 14, "type": "hash", "value": "f67890abcdef1234567890123456789abcdef0123456789abcdef4", "description": "键盘记录器模块SHA256", "metadata": {}},
        {"id": 15, "type": "hash", "value": "7890abcdef1234567890123456789abcdef0123456789abcdef5", "description": "持久化模块（注册表启动项）SHA256", "metadata": {}},
        {"id": 16, "type": "hash", "value": "890abcdef1234567890123456789abcdef0123456789abcdef6", "description": "凭据窃取工具（Mimikatz变种）SHA256", "metadata": {}},
        {"id": 17, "type": "hash", "value": "90abcdef1234567890123456789abcdef0123456789abcdef7", "description": "网络扫描模块SHA256", "metadata": {}},
        {"id": 18, "type": "hash", "value": "0abcdef1234567890123456789abcdef0123456789abcdef8", "description": "横向移动工具（PSExec变种）SHA256", "metadata": {}},
        
        {"id": 19, "type": "email", "value": "admin@malicious-c2-server.com", "description": "C2服务器管理邮箱，用于域名注册", "metadata": {}},
        {"id": 20, "type": "email", "value": "phishing@fake-bank-notice.com", "description": "钓鱼邮件发送者，伪装银行通知", "metadata": {}},
        {"id": 21, "type": "email", "value": "support@legitimate-looking.org", "description": "伪装的技术支持邮箱", "metadata": {}},
        {"id": 22, "type": "email", "value": "hr@company-phishing.com", "description": "HR钓鱼邮件发送者，伪装招聘通知", "metadata": {}},
        {"id": 23, "type": "email", "value": "it-security@internal-alert.net", "description": "IT安全钓鱼邮件，伪装安全警告", "metadata": {}},
        
        {"id": 24, "type": "url", "value": "https://malicious-c2-server.com/control", "description": "C2控制端点，接收指令", "metadata": {}},
        {"id": 25, "type": "url", "value": "https://cdn-malicious-distribution.org/download/payload.exe", "description": "恶意软件下载URL", "metadata": {}},
        {"id": 26, "type": "url", "value": "http://phishing-login.fake-bank.com/verify", "description": "银行钓鱼登录页面", "metadata": {}},
        {"id": 27, "type": "url", "value": "https://backup-c2-domain.net/heartbeat", "description": "心跳检查端点，确认存活", "metadata": {}},
        {"id": 28, "type": "url", "value": "ftp://192.168.1.100/exfiltrate", "description": "数据外泄FTP端点", "metadata": {}},
        {"id": 29, "type": "url", "value": "http://198.51.100.77/proxy/gate", "description": "代理网关URL", "metadata": {}},
        
        {"id": 30, "type": "asn", "value": "AS12345", "description": "已知恶意ASN，多次用于网络攻击", "metadata": {}},
        {"id": 31, "type": "asn", "value": "AS67890", "description": "可疑ASN，近期有恶意活动报告", "metadata": {}},
        
        {"id": 32, "type": "country", "value": "CN", "description": "中国", "metadata": {}},
        {"id": 33, "type": "country", "value": "RU", "description": "俄罗斯", "metadata": {}},
        {"id": 34, "type": "country", "value": "US", "description": "美国", "metadata": {}},
        {"id": 35, "type": "country", "value": "NL", "description": "荷兰", "metadata": {}},
    ]
    
    relations = [
        {"source": 0, "target": 3, "type": "resolves_to", "description": "主C2域名解析到主要C2 IP"},
        {"source": 1, "target": 4, "type": "resolves_to", "description": "备用C2域名解析到备用C2 IP"},
        {"source": 2, "target": 5, "type": "resolves_to", "description": "CDN域名解析到分发服务器IP"},
        
        {"source": 3, "target": 30, "type": "belongs_to_asn", "description": "主C2 IP属于恶意ASN12345"},
        {"source": 4, "target": 30, "type": "belongs_to_asn", "description": "备用C2 IP属于相同恶意ASN"},
        {"source": 6, "target": 30, "type": "belongs_to_asn", "description": "Tor出口IP属于恶意ASN"},
        {"source": 5, "target": 31, "type": "belongs_to_asn", "description": "分发IP属于可疑ASN67890"},
        {"source": 7, "target": 31, "type": "belongs_to_asn", "description": "代理IP属于可疑ASN"},
        {"source": 8, "target": 31, "type": "belongs_to_asn", "description": "外泄服务器IP属于可疑ASN"},
        
        {"source": 30, "target": 33, "type": "located_in", "description": "恶意ASN位于俄罗斯"},
        {"source": 31, "target": 35, "type": "located_in", "description": "可疑ASN位于荷兰"},
        
        {"source": 9, "target": 3, "type": "c2_server", "description": "Emotet主程序连接到主C2 IP"},
        {"source": 9, "target": 4, "type": "c2_server", "description": "Emotet备用C2连接"},
        {"source": 11, "target": 3, "type": "communicates_with", "description": "TrickBot与主C2通信"},
        {"source": 12, "target": 0, "type": "c2_server", "description": "Ryuk勒索软件使用主C2域名"},
        {"source": 13, "target": 3, "type": "uploaded_to", "description": "窃取的浏览器密码上传到C2"},
        {"source": 14, "target": 1, "type": "communicates_with", "description": "键盘记录器与备用C2通信"},
        {"source": 15, "target": 0, "type": "drops", "description": "持久化模块由主C2释放"},
        {"source": 16, "target": 6, "type": "connected_to", "description": "Mimikatz通过Tor出口连接"},
        {"source": 17, "target": 3, "type": "c2_server", "description": "网络扫描模块连接C2"},
        {"source": 18, "target": 3, "type": "communicates_with", "description": "横向移动工具与C2通信"},
        
        {"source": 9, "target": 25, "type": "downloaded_from", "description": "Emotet从CDN下载"},
        {"source": 11, "target": 25, "type": "downloaded_from", "description": "TrickBot从CDN下载"},
        {"source": 12, "target": 25, "type": "downloaded_from", "description": "Ryuk从CDN下载"},
        
        {"source": 9, "target": 10, "type": "drops", "description": "Emotet主程序释放加载器DLL"},
        {"source": 10, "target": 11, "type": "drops", "description": "加载器释放TrickBot"},
        {"source": 10, "target": 9, "type": "drops", "description": "加载器也会释放主程序副本"},
        {"source": 11, "target": 12, "type": "drops", "description": "TrickBot释放Ryuk勒索软件"},
        {"source": 11, "target": 13, "type": "drops", "description": "TrickBot释放信息窃取模块"},
        {"source": 11, "target": 14, "type": "drops", "description": "TrickBot释放键盘记录器"},
        {"source": 11, "target": 15, "type": "drops", "description": "TrickBot释放持久化模块"},
        {"source": 11, "target": 16, "type": "drops", "description": "TrickBot释放Mimikatz变种"},
        {"source": 11, "target": 17, "type": "drops", "description": "TrickBot释放网络扫描模块"},
        {"source": 11, "target": 18, "type": "drops", "description": "TrickBot释放横向移动工具"},
        
        {"source": 24, "target": 0, "type": "hosted_on", "description": "控制端点托管在主C2域名"},
        {"source": 25, "target": 2, "type": "hosted_on", "description": "下载URL托管在CDN域名"},
        {"source": 25, "target": 5, "type": "hosted_on", "description": "下载URL也托管在分发IP"},
        {"source": 27, "target": 1, "type": "hosted_on", "description": "心跳端点托管在备用域名"},
        {"source": 28, "target": 3, "type": "hosted_on", "description": "FTP端点在主C2 IP"},
        {"source": 29, "target": 7, "type": "hosted_on", "description": "代理网关在代理IP"},
        
        {"source": 19, "target": 0, "type": "registered_by", "description": "管理员邮箱注册了主C2域名"},
        {"source": 20, "target": 0, "type": "communicates_with", "description": "钓鱼邮箱与主C2通信"},
        {"source": 20, "target": 26, "type": "related_to", "description": "钓鱼邮件指向钓鱼登录页"},
        {"source": 21, "target": 2, "type": "communicates_with", "description": "伪装邮箱与CDN通信"},
        {"source": 22, "target": 1, "type": "communicates_with", "description": "HR钓鱼邮箱与备用C2通信"},
        {"source": 23, "target": 3, "type": "connected_to", "description": "IT钓鱼邮箱连接到主C2 IP"},
        
        {"source": 6, "target": 7, "type": "connected_to", "description": "Tor出口通过代理连接"},
        {"source": 7, "target": 3, "type": "communicates_with", "description": "代理与主C2通信"},
        {"source": 7, "target": 8, "type": "connected_to", "description": "代理连接到外泄服务器"},
        
        {"source": 13, "target": 8, "type": "uploaded_to", "description": "窃取的数据上传到外泄服务器"},
        {"source": 16, "target": 8, "type": "uploaded_to", "description": "窃取的凭据上传到外泄服务器"},
        
        {"source": 26, "target": 0, "type": "related_to", "description": "钓鱼页面收集的信息发送到C2"},
    ]
    
    return {
        "iocs": iocs,
        "relations": relations
    }


def main():
    """主函数"""
    print("=" * 60)
    print("IOC关联情报可视化工具 (改进版)")
    print("=" * 60)
    print()
    
    input_file = None
    for filename in ['ioc_data.json', 'data.json', 'input.json']:
        if os.path.exists(filename):
            input_file = filename
            break
    
    if input_file:
        print(f"✓ 发现输入文件: {input_file}")
        with open(input_file, 'r', encoding='utf-8') as f:
            data = json.load(f)
    else:
        print("ℹ 未找到输入文件，使用生成的示例数据")
        print()
        data = generate_sample_data()
        
        with open('ioc_data.json', 'w', encoding='utf-8') as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        print("✓ 示例数据已保存到: ioc_data.json")
    
    print()
    print(f"📊 数据统计:")
    print(f"  - 原始IOC节点数: {len(data.get('iocs', []))}")
    print(f"  - 原始关联关系数: {len(data.get('relations', []))}")
    print()
    
    visualizer = IOCVisualizer(data, filter_isolated=True)
    
    html_path = 'ioc_network.html'
    visualizer.generate_html(html_path)
    
    dot_path = 'ioc_network.dot'
    visualizer.generate_dot(dot_path)
    
    report_path = 'ioc_analysis_report.txt'
    visualizer.generate_report(report_path)
    
    print()
    print("=" * 60)
    print("生成完成！")
    print("=" * 60)
    print()
    print("输出文件:")
    print(f"  1. {html_path}  - HTML交互式可视化图谱")
    print(f"  2. {dot_path}   - Graphviz DOT格式文件")
    print(f"  3. {report_path} - 分析报告")
    print()
    print("改进特性:")
    print("  ✓ 节点标签完整显示，不截断")
    print("  ✓ 自动过滤孤立节点")
    print("  ✓ 核心节点加粗边框+金色边框+阴影效果")
    print("  ✓ 边标签默认隐藏，可勾选显示")
    print("  ✓ 物理引擎默认关闭，布局稳定")
    print("  ✓ 节点形状简化: 圆形(网络)、方形(文件)、菱形(身份)")
    print()
    print("使用说明:")
    print("  - 直接用浏览器打开HTML文件查看交互式图谱")
    print("  - 可点击侧边栏核心节点快速聚焦")
    print("  - 可勾选'显示边标签'查看关系类型")
    print()


if __name__ == '__main__':
    main()