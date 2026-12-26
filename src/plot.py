import json,matplotlib; matplotlib.use('Agg')
import matplotlib.pyplot as plt
from pathlib import Path
from matplotlib import font_manager as fm
fm.fontManager.addfont(str(Path.home()/'.local/share/fonts/NotoSansCJKkr-Regular.otf')); plt.rcParams.update({'font.family':'Noto Sans CJK KR','axes.unicode_minus':False,'text.color':'#191919','axes.labelcolor':'#666666','xtick.color':'#191919','ytick.color':'#666666'})
R=Path(__file__).resolve().parent.parent/'results'; S=json.load(open(R/'summary.json'))
M=[('raw','원본(비식별화 없음)','#b8b8b8'),('csl_rule','Netconan(확장)','#f47230'),('ts_json','Troubleshoot','#a03050'),('helmveil','HelmVeil(제안)','#00b894')]
fig,ax=plt.subplots(1,2,figsize=(12.5,4.6),gridspec_kw={'width_ratios':[5,2.6]})
def bars(a,groups,ms,get,fmt):
    w=.8/len(ms)
    for j,(k,l,c) in enumerate(ms):
        for g,(gk,_) in enumerate(groups):
            v,lo,hi=get(k,gk); x=g+(j-(len(ms)-1)/2)*w
            a.bar(x,v,w*.9,color=c,label=l if g==0 else None,zorder=2); a.plot([x,x],[lo,hi],color='#191919',lw=1,zorder=3); a.text(x,hi+.015,fmt(v),ha='center',va='bottom',fontsize=8.5)
    a.set_xticks(range(len(groups)),[g[1] for g in groups]); a.set_ylim(0,1.12); a.set_yticks([0,.25,.5,.75,1]); a.grid(axis='y',color='#e6e6e6',lw=.8,zorder=0); a.tick_params(length=0)
    for s in('top','right','left'): a.spines[s].set_visible(False)
    a.spines['bottom'].set_color('#b8b8b8')
bars(ax[0],[('all','전체'),('credential','자격증명'),('personal','개인정보'),('internal','내부 주소'),('script','스크립트')],M[1:],lambda k,g:S['priv'][f'{k}|{g}'],lambda v:f'{v*100:.0f}%')
bars(ax[1],[('haiku','Haiku 5.5'),('sonnet','Sonnet 5.6')],M,lambda k,g:[S['f1'][f'{g}|문맥 2종|{k}'][x] for x in(0,3,4)],lambda v:f'{v:.2f}')
ax[0].set_title('민감정보 노출률 (낮을수록 좋음)',loc='left',fontsize=11.5); ax[1].set_title('자격증명 오설정 탐지 F1 (높을수록 좋음)',loc='left',fontsize=11.5)
h,l=ax[1].get_legend_handles_labels(); fig.legend(h,l,loc='lower center',ncol=4,frameon=False,fontsize=10); fig.tight_layout(rect=(0,.07,1,1)); fig.savefig(R/'fig_paper.png',dpi=160)
